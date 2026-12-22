import React, { useMemo, useState } from 'react';
import {
  KeyRound,
  ShieldAlert,
  ShieldCheck,
  Radio,
  Cpu,
  Terminal,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Check,
  Lock,
} from 'lucide-react';

interface QkdSolutionEntry {
  id: string;
  name: string;
  organization: string;
  origin: string;
  category: 'COMMERCIAL_VENDOR' | 'OPEN_SOURCE';
  protocolFamily: string;
  maxDistanceOrScope: string;
  keyRateOrCapability: string;
  standardSupport: string;
  bestUseCase: string;
}

const QKD_ECOSYSTEM_CATALOG: QkdSolutionEntry[] = [
  {
    id: 'qkd-idq',
    name: 'Cerberis XGR & Clavis XG',
    organization: 'ID Quantique (IDQ)',
    origin: 'Switzerland',
    category: 'COMMERCIAL_VENDOR',
    protocolFamily: 'DV-QKD (COW / Decoy-State BB84) + Quantis QRNG',
    maxDistanceOrScope: 'Up to 100–120 km Dark Fiber',
    keyRateOrCapability: 'Up to 500 kbps · FIPS 140-3 QRNG',
    standardSupport: 'ETSI GS QKD 014 / 004 · ITU-T Y.3800',
    bestUseCase: 'Sovereign bank & government DCI encryption with ADVA/Ciena/Cisco Layer-1 encryptors',
  },
  {
    id: 'qkd-toshiba',
    name: 'Toshiba Long-Distance & Multiplexed QKD',
    organization: 'Toshiba Digital Solutions',
    origin: 'Japan / UK',
    category: 'COMMERCIAL_VENDOR',
    protocolFamily: 'DV-QKD (High-Speed T12 / Twin-Field QKD)',
    maxDistanceOrScope: '120 km standard · 600 km Twin-Field lab/testbed',
    keyRateOrCapability: 'Multi-Mbps metro secure key rate',
    standardSupport: 'ETSI GS QKD 014 · Co-existence on lit DWDM C-Band',
    bestUseCase: 'High-throughput metro fiber rings sharing existing telecom DWDM strands',
  },
  {
    id: 'qkd-luxquanta',
    name: 'NOVA LQ (Integrated Photonics)',
    organization: 'LuxQuanta',
    origin: 'Spain (EU)',
    category: 'COMMERCIAL_VENDOR',
    protocolFamily: 'CV-QKD (Continuous-Variable Gaussian Modulation)',
    maxDistanceOrScope: 'Up to 50–80 km Metro / EuroQCI',
    keyRateOrCapability: 'Coherent detection using telecom-grade silicon photonics',
    standardSupport: 'ETSI GS QKD 014 · EuroQCI Qualified',
    bestUseCase: 'Cost-efficient European metro deployments & telco central office racks',
  },
  {
    id: 'qkd-thinkquantum',
    name: 'QUKY & QUBE Industrial QKD',
    organization: 'ThinkQuantum',
    origin: 'Italy (EU)',
    category: 'COMMERCIAL_VENDOR',
    protocolFamily: 'DV-QKD (3-State Efficient BB84) + Free-Space/Fiber',
    maxDistanceOrScope: 'Up to 100 km Fiber · Satellite-ready optical links',
    keyRateOrCapability: 'Hardened telecom & critical utility form factor',
    standardSupport: 'ETSI GS QKD 014 · NIS2 / EuroQCI',
    bestUseCase: 'Energy grid utilities, defense campuses, and maritime/space hybrid links',
  },
  {
    id: 'qkd-qlabs',
    name: 'qOptica CV-QKD & TSF KMS',
    organization: 'QuintessenceLabs',
    origin: 'Australia',
    category: 'COMMERCIAL_VENDOR',
    protocolFamily: 'CV-QKD + qStream High-Speed QRNG + KMIP KMS',
    maxDistanceOrScope: 'Metro DCI + Multi-Cloud Key Orchestration',
    keyRateOrCapability: '1 Gbps QRNG entropy · Centralized KMIP/PKCS#11 KMS',
    standardSupport: 'ETSI GS QKD 014 · OASIS KMIP · FIPS 140-3',
    bestUseCase: 'Enterprise KMS unifying quantum entropy across VMware, OpenStack & HSMs',
  },
  {
    id: 'qkd-adva',
    name: 'FSP 3000 ConnectGuard + QKD-014',
    organization: 'Adtran / ADVA Optical Networking',
    origin: 'Germany / USA',
    category: 'COMMERCIAL_VENDOR',
    protocolFamily: 'DWDM Layer-1 AES-256-GCM + Hybrid PQC/QKD Key Ingestion',
    maxDistanceOrScope: 'Long-haul multi-span DWDM with trusted-node relay',
    keyRateOrCapability: '100G / 400G line-rate optical encryption (<1 µs latency)',
    standardSupport: 'ETSI GS QKD 014 · BSI / ANSSI Approved L1 Crypto',
    bestUseCase: 'Zero-overhead Dark Fiber DCI encryption between Paris PA4 & Frankfurt FR5',
  },
  {
    id: 'qkd-eagle1-euroqci',
    name: 'EAGLE-1 LEO Space-Segment QKD & EuroQCI OGS',
    organization: 'ESA / SES / European Commission (EuroQCI)',
    origin: 'Luxembourg / EU',
    category: 'COMMERCIAL_VENDOR',
    protocolFamily: 'Free-Space LEO Satellite DV-QKD + Optical Ground Station Relay',
    maxDistanceOrScope: 'Transcontinental & Overseas EU Territories (>1,200 km)',
    keyRateOrCapability: 'Orbital pass quantum key replenishment into terrestrial KME vaults',
    standardSupport: 'ETSI GS QKD 014 / 020 · EuroQCI Space Segment · ITU-T Y.3800',
    bestUseCase: 'Bridging Paris, Guadeloupe subsea CLS, maritime vessels, and isolated diplomatic enclaves',
  },
  {
    id: 'qkd-veriqloud-sdn',
    name: 'QNode / QKD-SDN Multi-Vendor Key Orchestrator',
    organization: 'VeriQloud / EuroQCI Consortium',
    origin: 'France (EU)',
    category: 'COMMERCIAL_VENDOR',
    protocolFamily: 'ETSI GS QKD 020 SDN Key-Relay & CatKDF Hybrid PQC/QKD',
    maxDistanceOrScope: 'Multi-hop National & Pan-European Trusted-Node Rings',
    keyRateOrCapability: 'Dynamic SDN path rerouting & automatic ML-KEM-1024 failover',
    standardSupport: 'ETSI GS QKD 014 / 015 / 020 · ANSSI / BSI Hybrid Combiner',
    bestUseCase: 'Unifying heterogeneous IDQ, LuxQuanta, and Toshiba QKD hardware into one sovereign SDN mesh',
  },
  {
    id: 'oss-etsi014-sim',
    name: 'ETSI GS QKD 014 Open KME / SAE Simulators',
    organization: 'Open-Source Community (Python / Rust / Docker)',
    origin: 'Global Open Source',
    category: 'OPEN_SOURCE',
    protocolFamily: 'REST HTTPS/JSON KME-to-SAE Key Delivery Emulation',
    maxDistanceOrScope: 'CI/CD DevSecOps & IPsec/WireGuard Integration Testing',
    keyRateOrCapability: 'Mock KME endpoints (status, enc_keys, dec_keys) with mTLS',
    standardSupport: 'ETSI GS QKD 014 v1.1.1 Reference OpenAPI Spec',
    bestUseCase: 'Building and validating QKD-aware firewalls & VPNs prior to hardware delivery',
  },
  {
    id: 'oss-qkdnetsim',
    name: 'QKDNetSim (ns-3 Quantum Module)',
    organization: 'Open-Source Research (ns-3 Consortium)',
    origin: 'EU / Global Open Source',
    category: 'OPEN_SOURCE',
    protocolFamily: 'Trusted-Node QKD Key Relay & SDN Routing Simulation',
    maxDistanceOrScope: 'Multi-hop national/continental QKD backbone topologies',
    keyRateOrCapability: 'Models key pool depletion, ETSI 014/004 latency & OSPF/BGP relay',
    standardSupport: 'ns-3 C++ · ETSI GS QKD 004 & 014 API Models',
    bestUseCase: 'Capacity planning for multi-DC Dark Fiber QKD key pools and failover paths',
  },
  {
    id: 'oss-quisp',
    name: 'QuISP (Quantum Internet Simulation Package)',
    organization: 'AQUA Lab (Keio University)',
    origin: 'Japan (Open Source)',
    category: 'OPEN_SOURCE',
    protocolFamily: 'Entanglement Swapping, Purification & Quantum Repeaters',
    maxDistanceOrScope: 'Large-scale Quantum Internet (OMNeT++ discrete-event)',
    keyRateOrCapability: 'Models full quantum link-layer error correction & routing',
    standardSupport: 'BSD-3-Clause · OMNeT++',
    bestUseCase: 'R&D for next-generation repeater-based long-haul QKD beyond 150 km',
  },
  {
    id: 'oss-netsquid',
    name: 'NetSquid (Network Simulator for Quantum Info)',
    organization: 'QuTech (TU Delft / TNO)',
    origin: 'Netherlands (EU)',
    category: 'OPEN_SOURCE',
    protocolFamily: 'Physical-Layer Photon Loss, Depolarization & BB84/E91',
    maxDistanceOrScope: 'High-fidelity physical optical fiber & quantum memory modeling',
    keyRateOrCapability: 'Python/Cython engine simulating QBER & eavesdropping physics',
    standardSupport: 'Python SDK · European Quantum Internet Alliance',
    bestUseCase: 'Accurate optical budget, attenuation (dB/km), and eavesdropper QBER modeling',
  },
  {
    id: 'oss-liboqs',
    name: 'Open Quantum Safe (liboqs & oqs-provider)',
    organization: 'Linux Foundation PQCA',
    origin: 'Global Open Source',
    category: 'OPEN_SOURCE',
    protocolFamily: 'Hybrid PQC (ML-KEM-1024 + ML-DSA-87) Fallback Combiner',
    maxDistanceOrScope: 'OpenSSL 3.5, BoringSSL, StrongSwan IPsec, OpenSSH',
    keyRateOrCapability: 'Combines QKD PSK + FIPS 203 ML-KEM via HKDF-SHA384',
    standardSupport: 'NIST FIPS 203 / 204 / 205 · MIT License',
    bestUseCase: 'Mandatory cryptographic defense-in-depth if optical QKD channel is cut or tapped',
  },
];

export const QkdEcosystemConsole: React.FC = () => {
  const [filterMode, setFilterMode] = useState<'ALL' | 'COMMERCIAL_VENDOR' | 'OPEN_SOURCE'>('ALL');
  const [linkProfile, setLinkProfile] = useState<'metro_dv' | 'longhaul_tf' | 'leo_eagle1'>('metro_dv');
  const [isEavesdropperActive, setIsEavesdropperActive] = useState<boolean>(false);
  const [keyGenerationEpoch, setKeyGenerationEpoch] = useState<number>(4182);
  const [copiedPayload, setCopiedPayload] = useState<boolean>(false);

  const linkMeta = useMemo(() => {
    if (linkProfile === 'longhaul_tf') {
      return {
        label: 'PA4 ↔ FR5 (Twin-Field TF-QKD · 480 km)',
        span: 'PA4-LYO-FR5 Ultra-Low-Loss 1550nm TF-QKD Fiber',
        nominalQber: 2.38,
        nominalRate: 148.4,
        nominalPool: 196608,
        kmeHost: 'kme-tfqkd-pa4.aegiscore.eu',
        saeId: 'sae-fra-fr5-tfqkd',
      };
    }
    if (linkProfile === 'leo_eagle1') {
      return {
        label: 'ESA EAGLE-1 LEO Pass ↔ OGS Paris / Guadeloupe',
        span: 'EAGLE-1 550km LEO Optical Downlink -> OGS-PAR-01',
        nominalQber: 2.74,
        nominalRate: 84.6,
        nominalPool: 131072,
        kmeHost: 'kme-ogs-eagle1.aegiscore.eu',
        saeId: 'sae-cls-guadeloupe-01',
      };
    }
    return {
      label: 'PA4 ↔ ZH4 (Decoy-State DV-QKD · 92 km)',
      span: 'PA4-ZH4 Dark Fiber 1310nm Quantum Channel',
      nominalQber: 1.84,
      nominalRate: 412.8,
      nominalPool: 262144,
      kmeHost: 'kme-par-pa4.aegiscore.eu',
      saeId: 'sae-fra-fr5',
    };
  }, [linkProfile]);

  const qberPct = isEavesdropperActive ? 14.62 : linkMeta.nominalQber;
  const qberThresholdPct = 11.0;
  const secureKeyRateKbps = isEavesdropperActive ? 0 : linkMeta.nominalRate;
  const keyPoolBytes = isEavesdropperActive ? 16384 : linkMeta.nominalPool;

  const filteredCatalog = useMemo(() => {
    if (filterMode === 'ALL') return QKD_ECOSYSTEM_CATALOG;
    return QKD_ECOSYSTEM_CATALOG.filter((item) => item.category === filterMode);
  }, [filterMode]);

  const etsi014JsonPayload = useMemo(() => {
    if (isEavesdropperActive) {
      return JSON.stringify(
        {
          standard: 'ETSI GS QKD 014 v1.3.1 / QKD 020 SDN',
          endpoint: `GET https://${linkMeta.kmeHost}/api/v1/keys/${linkMeta.saeId}/enc_keys`,
          http_status: 503,
          error_code: 'QKD_QBER_THRESHOLD_EXCEEDED',
          measured_qber_pct: qberPct,
          max_allowed_qber_pct: qberThresholdPct,
          optical_span: linkMeta.span,
          failover_action: 'ABORTED_QKD_INGESTION -> FALLBACK_TO_FIPS_203_ML_KEM_1024_HYBRID',
          backup_kem_standby: 'NIST_IR_8545_HQC_192',
          epoch: keyGenerationEpoch,
        },
        null,
        2
      );
    }
    return JSON.stringify(
      {
        standard: 'ETSI GS QKD 014 v1.3.1 / QKD 020 SDN',
        endpoint: `GET https://${linkMeta.kmeHost}/api/v1/keys/${linkMeta.saeId}/enc_keys?number=1&size=256`,
        http_status: 200,
        optical_span: linkMeta.span,
        measured_qber_pct: qberPct,
        secure_key_rate_kbps: secureKeyRateKbps,
        keys: [
          {
            key_ID: `aegiscore-qkd-epoch-${keyGenerationEpoch}-9f3a`,
            key_size_bits: 256,
            combiner: 'BSI_CatKDF_HKDF-SHA384(X25519 || ML_KEM_1024_SS || QKD_PSK)',
            consumer_sae: 'adva-fsp3000-l1-encryptor-fr5',
          },
        ],
      },
      null,
      2
    );
  }, [isEavesdropperActive, keyGenerationEpoch, linkMeta, qberPct, secureKeyRateKbps]);

  const handleCopyPayload = () => {
    void navigator.clipboard?.writeText(etsi014JsonPayload);
    setCopiedPayload(true);
    window.setTimeout(() => setCopiedPayload(false), 1800);
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-purple-400 font-semibold">
            <KeyRound className="w-4 h-4 shrink-0" />
            <span>Quantum Key Distribution (QKD) · ETSI GS QKD 014 · Commercial &amp; Open-Source Stack</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            QKD Optical Key-Exchange Monitor &amp; Global Vendor / Open-Source Ecosystem
          </h2>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            Pairs physics-based Quantum Key Distribution (DV-QKD / CV-QKD) over Dark Fiber with FIPS 203 ML-KEM-1024 hybrid fallback. Continuously monitors Quantum Bit Error Rate (QBER) to detect optical fiber tapping attempts in real time.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setIsEavesdropperActive((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-mono font-semibold transition-colors cursor-pointer ${
              isEavesdropperActive
                ? 'bg-emerald-500 hover:bg-emerald-400 text-slate-950'
                : 'bg-rose-950 hover:bg-rose-900 text-rose-200 border border-rose-700'
            }`}
          >
            {isEavesdropperActive ? (
              <>
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Clear Fiber Tap</span>
              </>
            ) : (
              <>
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>Simulate Eve Fiber Tap</span>
              </>
            )}
          </button>
          <button
            type="button"
            onClick={() => setKeyGenerationEpoch((prev) => prev + 1)}
            disabled={isEavesdropperActive}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 disabled:opacity-40 border border-slate-700 text-xs font-mono text-slate-200 transition-colors cursor-pointer"
          >
            <Radio className="w-3.5 h-3.5 text-cyan-400" />
            <span>Rotate QKD Key</span>
          </button>
        </div>
      </div>

      {/* Live QKD Optical Channel Telemetry & ETSI GS QKD 014 Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
            <span className="text-xs font-bold text-slate-100">
              {linkMeta.label}
            </span>
            <span
              className={`text-[11px] font-mono font-semibold ${
                isEavesdropperActive ? 'text-rose-400' : 'text-emerald-400'
              }`}
            >
              {isEavesdropperActive ? 'TAP DETECTED · ABORTED' : 'QUANTUM LOCK NOMINAL'}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg font-mono text-[11px]">
            {(
              [
                { id: 'metro_dv', label: 'Metro DV-QKD' },
                { id: 'longhaul_tf', label: 'Twin-Field 480km' },
                { id: 'leo_eagle1', label: 'EAGLE-1 LEO' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setLinkProfile(opt.id)}
                className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  linkProfile === opt.id
                    ? 'bg-purple-500/20 text-purple-200 font-semibold border border-purple-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-2 gap-3 font-mono tabular-nums">
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
              <div className="text-[10px] text-slate-500">Measured QBER (Max 11%)</div>
              <div
                className={`text-lg font-bold mt-0.5 ${
                  isEavesdropperActive ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {qberPct.toFixed(2)}%
              </div>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
              <div className="text-[10px] text-slate-500">Secure Key Rate</div>
              <div className="text-lg font-bold text-cyan-300 mt-0.5">
                {secureKeyRateKbps.toFixed(1)} kbps
              </div>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
              <div className="text-[10px] text-slate-500">KME Key Buffer Pool</div>
              <div className="text-sm font-bold text-slate-100 mt-0.5">
                {(keyPoolBytes / 1024).toFixed(0)} KB
              </div>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
              <div className="text-[10px] text-slate-500">Active Key Combiner</div>
              <div className="text-xs font-bold text-purple-300 mt-1">
                {isEavesdropperActive ? 'ML-KEM-1024 Fallback' : 'QKD + ML-KEM Hybrid'}
              </div>
            </div>
          </div>

          {/* QBER Gauge Bar */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span className="text-slate-400">Shor-Preskill Security Bound (11.0% QBER)</span>
              <span className={isEavesdropperActive ? 'text-rose-400 font-bold' : 'text-slate-300'}>
                {qberPct.toFixed(2)}% / 20%
              </span>
            </div>
            <div className="relative h-2 bg-slate-900 rounded-full overflow-hidden border border-slate-800">
              <div
                className={`h-full transition-all duration-300 ${
                  isEavesdropperActive ? 'bg-rose-500' : 'bg-emerald-500'
                }`}
                style={{ width: `${Math.min(100, (qberPct / 20) * 100)}%` }}
              />
              <div
                className="absolute top-0 bottom-0 w-0.5 bg-amber-400"
                style={{ left: '55%' }}
                title="11% QBER Abort Threshold"
              />
            </div>
          </div>

          <div
            className={`rounded-lg border p-3 text-xs flex items-start gap-2.5 ${
              isEavesdropperActive
                ? 'bg-rose-950/40 border-rose-800 text-rose-200'
                : 'bg-slate-900 border-slate-800 text-slate-300'
            }`}
          >
            {isEavesdropperActive ? (
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            ) : (
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            )}
            <p className="leading-relaxed">
              {isEavesdropperActive
                ? 'Photon disturbance exceeded 11% QBER due to suspected fiber splice/tap. KME immediately discarded compromised sifted bits and maintained encrypted DCI throughput via FIPS 203 ML-KEM-1024 + AES-256-GCM.'
                : 'Continuous photon state verification nominal. Fresh 256-bit quantum keys are rotated every 60 seconds into Layer-1 DWDM optical encryptors via ETSI GS QKD 014.'}
            </p>
          </div>
        </div>

        {/* Right: ETSI GS QKD 014 REST API Inspector */}
        <div className="xl:col-span-7 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-3">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
              <div className="flex items-center gap-2 text-xs font-bold text-slate-100">
                <Terminal className="w-4 h-4 text-purple-400" />
                <span>ETSI GS QKD 014 REST KME/SAE Exchange Payload</span>
              </div>
              <button
                type="button"
                onClick={handleCopyPayload}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
              >
                {copiedPayload ? (
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                ) : (
                  <Copy className="w-3.5 h-3.5 text-cyan-400" />
                )}
                <span>{copiedPayload ? 'Copied' : 'Copy JSON'}</span>
              </button>
            </div>
            <pre className="bg-slate-900 border border-slate-800 rounded-lg p-3.5 font-mono text-[11px] text-purple-200/95 overflow-x-auto leading-relaxed">
              {etsi014JsonPayload}
            </pre>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400 pt-2 border-t border-slate-800">
            <span className="inline-flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-emerald-400" />
              Vendor-neutral ETSI GS QKD 014 HTTPS mTLS interface
            </span>
            <span className="tabular-nums">Epoch #{keyGenerationEpoch}</span>
          </div>
        </div>
      </div>

      {/* Commercial Vendors & Open-Source QKD Catalog */}
      <div className="space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="text-xs font-semibold text-slate-200 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-cyan-400" />
            <span>Commercial QKD Hardware Vendors &amp; Open-Source Quantum Simulators</span>
          </div>

          <div className="inline-flex p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            {(
              [
                { id: 'ALL', label: `All (${QKD_ECOSYSTEM_CATALOG.length})` },
                {
                  id: 'COMMERCIAL_VENDOR',
                  label: `Commercial Vendors (${QKD_ECOSYSTEM_CATALOG.filter((i) => i.category === 'COMMERCIAL_VENDOR').length})`,
                },
                {
                  id: 'OPEN_SOURCE',
                  label: `Open Source (${QKD_ECOSYSTEM_CATALOG.filter((i) => i.category === 'OPEN_SOURCE').length})`,
                },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilterMode(tab.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  filterMode === tab.id
                    ? 'bg-purple-500/20 text-purple-200 font-semibold border border-purple-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {filteredCatalog.map((item) => (
            <div
              key={item.id}
              className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2.5 flex flex-col justify-between"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                  <span
                    className={
                      item.category === 'COMMERCIAL_VENDOR'
                        ? 'text-cyan-400 font-semibold'
                        : 'text-emerald-400 font-semibold'
                    }
                  >
                    {item.category === 'COMMERCIAL_VENDOR' ? 'Commercial Hardware' : 'Open Source'}
                  </span>
                  <span className="text-slate-500">{item.origin}</span>
                </div>
                <div>
                  <h3 className="text-sm font-bold text-slate-100">{item.name}</h3>
                  <div className="text-xs text-slate-400">{item.organization}</div>
                </div>
                <div className="space-y-1 text-[11px] font-mono pt-1 border-t border-slate-800/80">
                  <div className="text-purple-300">{item.protocolFamily}</div>
                  <div className="text-slate-400">Range: {item.maxDistanceOrScope}</div>
                  <div className="text-slate-300">{item.keyRateOrCapability}</div>
                </div>
              </div>

              <div className="pt-2.5 border-t border-slate-800/80 space-y-1 text-[11px]">
                <div className="flex items-center gap-1.5 font-mono text-emerald-400">
                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                  <span>{item.standardSupport}</span>
                </div>
                <p className="text-slate-400 leading-snug">{item.bestUseCase}</p>
              </div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
};
