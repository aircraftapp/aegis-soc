import React, { useMemo, useState } from 'react';
import {
  Atom,
  BookOpen,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FileCode2,
  KeyRound,
  Layers,
  Lock,
  Radio,
  Satellite,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Terminal,
} from 'lucide-react';
import {
  ResponsiveContainer,
  ComposedChart,
  BarChart,
  Bar,
  Area,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  Legend,
} from 'recharts';

type WorkbenchTab = 'pqc_suite' | 'qkd_physics' | 'mosca_cbom' | 'research_refs';
type QkdModalityId = 'dv_bb84' | 'cv_qkd' | 'mdi_qkd' | 'tf_qkd' | 'leo_eagle1';

interface PqcAlgorithmSpec {
  id: string;
  name: string;
  standard: string;
  family: 'Module-Lattice' | 'Code-Based (Non-Lattice)' | 'Stateless Hash-Based' | 'NTRU-Lattice';
  purpose: 'KEM (Key Establishment)' | 'Digital Signature';
  nistCategory: 'Cat-1' | 'Cat-3' | 'Cat-5';
  publicKeyBytes: number;
  ciphertextOrSigBytes: number;
  sharedSecretOrHashBytes: number;
  status: 'FINALIZED_FIPS' | 'SELECTED_BACKUP_2025' | 'DRAFT_FIPS_206';
  hybridProfile: string;
  useCase: string;
  cliConfig: string;
}

const PQC_ALGORITHM_SPECS: PqcAlgorithmSpec[] = [
  {
    id: 'ml-kem-768',
    name: 'ML-KEM-768 (Kyber)',
    standard: 'NIST FIPS 203 (Aug 2024)',
    family: 'Module-Lattice',
    purpose: 'KEM (Key Establishment)',
    nistCategory: 'Cat-3',
    publicKeyBytes: 1184,
    ciphertextOrSigBytes: 1088,
    sharedSecretOrHashBytes: 32,
    status: 'FINALIZED_FIPS',
    hybridProfile: 'TLS 1.3 X25519MLKEM768 · OpenSSH mlkem768x25519-sha256',
    useCase: 'Default enterprise TLS 1.3, OpenSSH, and RFC 9370 IPsec IKEv2 hybrid key exchange.',
    cliConfig: `# OpenSSL 3.5 / nginx TLS 1.3 Hybrid ML-KEM-768
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;

# OpenSSH 9.9+ (sshd_config)
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com`,
  },
  {
    id: 'ml-kem-1024',
    name: 'ML-KEM-1024 (CNSA 2.0)',
    standard: 'NIST FIPS 203 · NSA CNSA 2.0',
    family: 'Module-Lattice',
    purpose: 'KEM (Key Establishment)',
    nistCategory: 'Cat-5',
    publicKeyBytes: 1568,
    ciphertextOrSigBytes: 1568,
    sharedSecretOrHashBytes: 32,
    status: 'FINALIZED_FIPS',
    hybridProfile: 'WireGuard + Rosenpass PSK · ETSI QKD 014 CatKDF Combiner',
    useCase: 'National Security Systems (NSS), sovereign backbones, OT diodes, and QKD hybrid failover.',
    cliConfig: `# StrongSwan swanctl.conf (IETF RFC 9370 + RFC 9242 Fragmentation)
connections {
  sovereign-backbone {
    version = 2
    fragmentation = yes
    proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem1024
  }
}`,
  },
  {
    id: 'hqc-192',
    name: 'HQC-192 (Backup KEM)',
    standard: 'NIST IR 8545 (Selected Mar 2025)',
    family: 'Code-Based (Non-Lattice)',
    purpose: 'KEM (Key Establishment)',
    nistCategory: 'Cat-3',
    publicKeyBytes: 4522,
    ciphertextOrSigBytes: 9026,
    sharedSecretOrHashBytes: 64,
    status: 'SELECTED_BACKUP_2025',
    hybridProfile: 'Crypto-Agile Fallback to ML-KEM (Zero Lattice Monoculture)',
    useCase: 'Mathematical hedge against potential future cryptanalysis breakthroughs on structured lattices.',
    cliConfig: `# AegisCore Crypto-Agility Policy (HQC-192 Standby Profile)
aegis-pqc-ctl policy set-backup-kem \\
  --primary X25519MLKEM1024 \\
  --fallback X25519HQC192 \\
  --combiner HKDF-SHA384-CATKDF`,
  },
  {
    id: 'ml-dsa-87',
    name: 'ML-DSA-87 (Dilithium)',
    standard: 'NIST FIPS 204 · NSA CNSA 2.0',
    family: 'Module-Lattice',
    purpose: 'Digital Signature',
    nistCategory: 'Cat-5',
    publicKeyBytes: 2592,
    ciphertextOrSigBytes: 4627,
    sharedSecretOrHashBytes: 64,
    status: 'FINALIZED_FIPS',
    hybridProfile: 'Composite X.509 PKI (ECDSA P-384 + ML-DSA-87)',
    useCase: 'Enterprise PKI certificates, firmware signing, and immutable forensic Chain of Custody seals.',
    cliConfig: `# OpenSSL 3.5 ML-DSA-87 Certificate Authority Signing
openssl genpkey -algorithm ML-DSA-87 -out ca-mldsa87.key
openssl req -new -x509 -key ca-mldsa87.key -days 3650 \\
  -subj "/CN=AegisCore Sovereign Root CA (FIPS 204)" -out ca-mldsa87.crt`,
  },
  {
    id: 'fn-dsa-1024',
    name: 'FN-DSA-1024 (Falcon)',
    standard: 'NIST FIPS 206 (Draft Standard)',
    family: 'NTRU-Lattice',
    purpose: 'Digital Signature',
    nistCategory: 'Cat-5',
    publicKeyBytes: 1793,
    ciphertextOrSigBytes: 1280,
    sharedSecretOrHashBytes: 64,
    status: 'DRAFT_FIPS_206',
    hybridProfile: 'Compact MTU Signatures for DNSSEC, RPKI ROAs & BGPsec',
    useCase: 'Bandwidth-constrained packet headers, DNSSEC zones, IoT telemetry, and RPKI route origin attestation.',
    cliConfig: `# Compact PQC Signature Verification Profile (DNSSEC / RPKI)
aegis-pki sign --algorithm FN-DSA-1024 \\
  --payload rpki-roa-eu-as20940.der \\
  --max-signature-bytes 1280`,
  },
  {
    id: 'slh-dsa-256f',
    name: 'SLH-DSA-SHA2-256f (SPHINCS+)',
    standard: 'NIST FIPS 205 (Aug 2024)',
    family: 'Stateless Hash-Based',
    purpose: 'Digital Signature',
    nistCategory: 'Cat-5',
    publicKeyBytes: 64,
    ciphertextOrSigBytes: 49856,
    sharedSecretOrHashBytes: 64,
    status: 'FINALIZED_FIPS',
    hybridProfile: 'Root CA Offline HSM Anchor & Bootloader Firmware Attestation',
    useCase: 'Ultra-conservative security relying solely on hash preimage resistance for 20+ year root trust anchors.',
    cliConfig: `# Open-Source HSM (Nitrokey NetHSM / CrypTech) Offline Root Firmware Sign (FIPS 205)
openssl pkeyutl -sign -inkey slh-dsa-sha2-256f-root.pem \\
  -in openbsd-pf-kernel-7.7.bin -out kernel.bin.slhdsa.sig`,
  },
];

interface QkdModalitySpec {
  id: QkdModalityId;
  name: string;
  shortLabel: string;
  mechanism: string;
  maxDistanceKm: number;
  baseKeyRateKbps: number;
  attenuationFactor: number;
  baseQberPct: number;
  detectorSideChannelProof: boolean;
  standardRef: string;
  summary: string;
}

const QKD_MODALITIES: QkdModalitySpec[] = [
  {
    id: 'dv_bb84',
    name: 'DV-QKD (Decoy-State BB84 / COW)',
    shortLabel: 'DV-QKD BB84',
    mechanism: 'Weak coherent single-photon pulses with decoy states preventing photon-number-splitting (PNS) attacks.',
    maxDistanceKm: 130,
    baseKeyRateKbps: 620,
    attenuationFactor: 1.0,
    baseQberPct: 1.4,
    detectorSideChannelProof: false,
    standardRef: 'ETSI GS QKD 004 / 014 / 015 · ISO/IEC 23837',
    summary: 'Most mature commercial hardware (ID Quantique Cerberis, Toshiba, ThinkQuantum) for 10–120 km metro dark fiber.',
  },
  {
    id: 'cv_qkd',
    name: 'CV-QKD (Continuous-Variable Gaussian)',
    shortLabel: 'CV-QKD Coherent',
    mechanism: 'Modulates amplitude & phase quadratures of coherent laser light; uses standard telecom homodyne/heterodyne detectors.',
    maxDistanceKm: 85,
    baseKeyRateKbps: 1450,
    attenuationFactor: 1.28,
    baseQberPct: 1.9,
    detectorSideChannelProof: false,
    standardRef: 'ETSI GS QKD 014 · EuroQCI Silicon Photonics',
    summary: 'Ultra-high metro key rate at shorter spans (<60 km) with seamless DWDM C-Band co-existence (LuxQuanta, QuintessenceLabs).',
  },
  {
    id: 'mdi_qkd',
    name: 'MDI-QKD (Measurement-Device-Independent)',
    shortLabel: 'MDI-QKD',
    mechanism: 'Alice & Bob both transmit photons to an untrusted central Bell-state measurement relay (Charlie).',
    maxDistanceKm: 280,
    baseKeyRateKbps: 240,
    attenuationFactor: 0.62,
    baseQberPct: 2.1,
    detectorSideChannelProof: true,
    standardRef: 'Lo-Curty-Qi PRL 2012 · ETSI GS QKD 020 SDN',
    summary: 'Eliminates all detector side-channel attacks (blinding, time-shift) even if the central relay node is controlled by an adversary.',
  },
  {
    id: 'tf_qkd',
    name: 'TF-QKD (Twin-Field Long-Haul)',
    shortLabel: 'TF-QKD (600km)',
    mechanism: 'Single-photon interference at central node scales key rate with √η instead of η, shattering the PLOB repeaterless bound.',
    maxDistanceKm: 600,
    baseKeyRateKbps: 185,
    attenuationFactor: 0.34,
    baseQberPct: 2.3,
    detectorSideChannelProof: true,
    standardRef: 'Lucamarini et al. Nature 2018 · Toshiba 600 km Field Demo',
    summary: 'Enables inter-city sovereign dark-fiber backbones (e.g., Paris ↔ Lyon ↔ Frankfurt) without intermediate trusted relays.',
  },
  {
    id: 'leo_eagle1',
    name: 'Space-Segment LEO Satellite QKD (ESA EAGLE-1)',
    shortLabel: 'LEO Satellite QKD',
    mechanism: 'Free-space optical downlink from Low Earth Orbit (~550 km altitude) to sovereign Optical Ground Stations (OGS).',
    maxDistanceKm: 1200,
    baseKeyRateKbps: 95,
    attenuationFactor: 0.16,
    baseQberPct: 2.6,
    detectorSideChannelProof: false,
    standardRef: 'EU EuroQCI Space Segment · ESA / SES EAGLE-1 · ITU-T Y.3800',
    summary: 'Bridges transcontinental & overseas territories (Paris ↔ Guadeloupe / Maritime fleets) where terrestrial fiber QKD cannot reach.',
  },
];

interface CbomAssetRow {
  bomRef: string;
  component: string;
  osOrAppliance: string;
  primitive: string;
  algorithm: string;
  keyLengthBits: number;
  quantumStatus: 'QUANTUM_SAFE_HYBRID' | 'QUANTUM_SAFE_PQC' | 'QUANTUM_VULNERABLE_LEGACY';
  targetMigration: string;
}

const CBOM_INVENTORY: CbomAssetRow[] = [
  {
    bomRef: 'cbom-01-openbsd-iked',
    component: 'OpenBSD 7.7 PF / iked IKEv2 VPN',
    osOrAppliance: 'obsd-gw-edge-alpha',
    primitive: 'key-agreement',
    algorithm: 'X25519 + ML-KEM-768 (RFC 9370)',
    keyLengthBits: 256,
    quantumStatus: 'QUANTUM_SAFE_HYBRID',
    targetMigration: 'Verified · Upgrade to ML-KEM-1024 in 2027',
  },
  {
    bomRef: 'cbom-02-wireguard-rosenpass',
    component: 'Linux eBPF WireGuard + Rosenpass',
    osOrAppliance: 'lin-ebpf-xdp-core01',
    primitive: 'kem-psk-rotation',
    algorithm: 'ML-KEM-1024 + Classic McEliece PSK',
    keyLengthBits: 256,
    quantumStatus: 'QUANTUM_SAFE_HYBRID',
    targetMigration: 'CNSA 2.0 Compliant (120s rekey)',
  },
  {
    bomRef: 'cbom-03-dwdm-qkd',
    component: 'ADVA FSP 3000 L1 Optical Trunk',
    osOrAppliance: 'pa4-fr5-dwdm-01',
    primitive: 'qkd-pqc-combiner',
    algorithm: 'ETSI GS QKD 014 + ML-KEM-1024 (CatKDF)',
    keyLengthBits: 256,
    quantumStatus: 'QUANTUM_SAFE_HYBRID',
    targetMigration: 'Dual Physics + Lattice Active',
  },
  {
    bomRef: 'cbom-04-hsm-root-ca',
    component: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) Forensics Signer',
    osOrAppliance: 'zrh-hsm-quorum-01',
    primitive: 'signature',
    algorithm: 'ML-DSA-87 + SLH-DSA-256f (FIPS 204/205)',
    keyLengthBits: 256,
    quantumStatus: 'QUANTUM_SAFE_PQC',
    targetMigration: 'Certified Custody & Boot Attestation',
  },
  {
    bomRef: 'cbom-05-clearing-tls12',
    component: 'Legacy SWIFT / SEPA Edge Proxy',
    osOrAppliance: 'pa-5450-perimeter-core',
    primitive: 'key-transport',
    algorithm: 'RSA-2048 + AES-128-GCM (TLS 1.2)',
    keyLengthBits: 2048,
    quantumStatus: 'QUANTUM_VULNERABLE_LEGACY',
    targetMigration: 'PRIORITY 1: Cutover to TLS 1.3 X25519MLKEM768',
  },
  {
    bomRef: 'cbom-06-freebsd-lims',
    component: 'FreeBSD 14.2 IPFW StrongSwan Link',
    osOrAppliance: 'fbsd-router-dummynet',
    primitive: 'key-agreement',
    algorithm: 'ECDH P-256 + AES-256-CBC (IKEv2)',
    keyLengthBits: 256,
    quantumStatus: 'QUANTUM_VULNERABLE_LEGACY',
    targetMigration: 'PRIORITY 2: Enable RFC 9370 ke1_mlkem768',
  },
];

const RESEARCH_REFERENCES = [
  {
    code: 'NIST FIPS 203 / 204 / 205',
    year: '2024',
    title: 'Module-Lattice KEM (ML-KEM), Module-Lattice Signatures (ML-DSA), and Stateless Hash-Based Signatures (SLH-DSA)',
    identifier: 'DOI: 10.6028/NIST.FIPS.203 · 10.6028/NIST.FIPS.204 · 10.6028/NIST.FIPS.205',
    takeaway: 'Primary post-quantum cryptographic standards replacing RSA, DH, ECDSA, and EdDSA across federal and enterprise systems.',
  },
  {
    code: 'NIST IR 8545 & NIST IR 8547',
    year: '2025',
    title: 'Selection of HQC as Code-Based Backup KEM & Transition to Post-Quantum Cryptography Standards (2030/2035 Deprecation)',
    identifier: 'NIST IR 8545 (Mar 2025) · NIST IR 8547 · Draft FIPS 206 (FN-DSA)',
    takeaway: 'Eliminates single-family lattice monoculture via HQC backup KEM and mandates deprecation of 112-bit/classical public-key crypto post-2030.',
  },
  {
    code: 'IETF RFC 9370 & RFC 9242',
    year: '2023–2025',
    title: 'Multiple Key Exchanges in IKEv2 & Intermediate Exchange for Post-Quantum IPsec Fragmentation',
    identifier: 'RFC 9370 · RFC 9242 · draft-ietf-tls-ecdhe-mlkem (X25519MLKEM768)',
    takeaway: 'Standardizes hybrid classical + ML-KEM key exchanges in IPsec VPNs and TLS 1.3 without breaking UDP MTU or middleboxes.',
  },
  {
    code: 'ETSI GS QKD 014 / 015 / 020',
    year: '2024–2026',
    title: 'Protocol and Data Format of REST-Based Key Delivery API, QKD Security Proofs, and SDN QKD Network Interoperability',
    identifier: 'ETSI GS QKD 014 v1.1.1 / v1.3.1 · ETSI GS QKD 015 · ETSI GS QKD 020',
    takeaway: 'Defines vendor-neutral HTTPS mTLS key delivery from Key Management Entities (KME) to Secure Application Entities (SAE) across EuroQCI.',
  },
  {
    code: 'ANSSI / BSI Joint Position Paper',
    year: '2025–2026',
    title: 'European Position on Quantum Key Distribution & Hybrid Post-Quantum Migration (BSI TR-02102-1 & ANSSI Avis PQC)',
    identifier: 'ANSSI-PA-098 · BSI TR-02102-1 (CatKDF Combiner) · EU Coordinated PQC Roadmap',
    takeaway: 'Mandates hybrid PQC for mass-scale migration first while combining QKD strictly with PQC via CatKDF/HKDF combiners on high-assurance dark fiber.',
  },
  {
    code: 'Lucamarini et al. (Nature) & ESA EAGLE-1',
    year: '2018–2026',
    title: 'Overcoming the Rate-Distance Limit of Quantum Key Distribution Without Quantum Repeaters (TF-QKD) & EuroQCI Space Segment',
    identifier: 'DOI: 10.1038/s41586-018-0066-6 · ESA/SES EAGLE-1 LEO Mission',
    takeaway: 'Demonstrates 600 km terrestrial Twin-Field QKD and LEO satellite optical key relay to bridge transcontinental and maritime trust boundaries.',
  },
];

export const PqcQkdResearchWorkbench: React.FC = () => {
  const [activeTab, setActiveTab] = useState<WorkbenchTab>('pqc_suite');
  const [selectedAlgId, setSelectedAlgId] = useState<string>(PQC_ALGORITHM_SPECS[0].id);
  const [copiedCli, setCopiedCli] = useState(false);

  // QKD Physics Lab state
  const [selectedModality, setSelectedModality] = useState<QkdModalityId>('tf_qkd');
  const [fiberAttenuationDbKm, setFiberAttenuationDbKm] = useState<number>(0.2);
  const [eveSpliceActive, setEveSpliceActive] = useState<boolean>(false);

  // Mosca's Inequality state (X + Y > Z)
  const [shelfLifeX, setShelfLifeX] = useState<number>(15);
  const [migrationTimeY, setMigrationTimeY] = useState<number>(4);
  const [crqcHorizonZ, setCrqcHorizonZ] = useState<number>(12);

  // CBOM Export feedback
  const [cbomNotice, setCbomNotice] = useState<string | null>(null);

  const activeAlg = useMemo(
    () => PQC_ALGORITHM_SPECS.find((a) => a.id === selectedAlgId) || PQC_ALGORITHM_SPECS[0],
    [selectedAlgId]
  );

  const activeModalitySpec = useMemo(
    () => QKD_MODALITIES.find((m) => m.id === selectedModality) || QKD_MODALITIES[0],
    [selectedModality]
  );

  // Size comparison chart data (log-friendly / direct KB view)
  const algSizeChartData = useMemo(
    () =>
      PQC_ALGORITHM_SPECS.map((a) => ({
        name: a.name.split(' ')[0],
        publicKeyKB: Number((a.publicKeyBytes / 1024).toFixed(2)),
        payloadKB: Number((a.ciphertextOrSigBytes / 1024).toFixed(2)),
      })),
    []
  );

  // QKD Optical Link Budget simulation curve across distance
  const qkdPhysicsCurve = useMemo(() => {
    const maxDist = activeModalitySpec.id === 'leo_eagle1' ? 1200 : activeModalitySpec.maxDistanceKm;
    const steps = 10;
    const stepKm = maxDist / steps;

    return Array.from({ length: steps + 1 }, (_, i) => {
      const distKm = Math.round(i * stepKm);
      const lossDb = distKm * fiberAttenuationDbKm * activeModalitySpec.attenuationFactor;
      const transmission = Math.pow(10, -lossDb / 10);
      const rawRate = activeModalitySpec.baseKeyRateKbps * transmission;
      const qberNoise =
        activeModalitySpec.baseQberPct +
        (distKm / maxDist) * 5.2 +
        (fiberAttenuationDbKm - 0.18) * 14 +
        (eveSpliceActive ? 10.8 : 0);
      const qberPct = Number(Math.min(24, qberNoise).toFixed(2));
      const secureRateKbps = qberPct >= 11.0 ? 0 : Number(Math.max(0.2, rawRate).toFixed(1));

      return {
        distance: `${distKm} km`,
        distKm,
        secureRateKbps,
        qberPct,
        lossDb: Number(lossDb.toFixed(1)),
      };
    });
  }, [activeModalitySpec, fiberAttenuationDbKm, eveSpliceActive]);

  const moscaSum = shelfLifeX + migrationTimeY;
  const moscaDeficitYears = moscaSum - crqcHorizonZ;
  const moscaExposed = moscaDeficitYears > 0;

  const handleCopyCli = () => {
    void navigator.clipboard?.writeText(activeAlg.cliConfig);
    setCopiedCli(true);
    window.setTimeout(() => setCopiedCli(false), 1800);
  };

  const handleExportCbomJson = () => {
    const exportedAt = new Date().toISOString();
    const cbomPayload = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      serialNumber: `urn:uuid:aegiscore-cbom-${Date.now()}`,
      version: 1,
      metadata: {
        timestamp: exportedAt,
        component: {
          type: 'platform',
          name: 'AegisCore XDR & Sovereign Multi-OS Firewall Command Center',
          version: '4.2.0',
        },
        properties: [
          { name: 'aegiscore:pqc:compliance', value: 'NIST FIPS 203/204/205 · NIST IR 8545 HQC · CNSA 2.0' },
          { name: 'aegiscore:qkd:standard', value: 'ETSI GS QKD 014 / 015 / 020 · EuroQCI' },
          { name: 'aegiscore:mosca:risk_status', value: moscaExposed ? 'EXPOSED_MIGRATE_NOW' : 'WITHIN_MARGIN' },
        ],
      },
      components: CBOM_INVENTORY.map((row) => ({
        type: 'cryptographic-asset',
        'bom-ref': row.bomRef,
        name: row.component,
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: row.primitive,
            parameterSetIdentifier: row.algorithm,
            classicalSecurityLevel: row.keyLengthBits,
            nistQuantumSecurityLevel: row.quantumStatus === 'QUANTUM_VULNERABLE_LEGACY' ? 0 : 5,
          },
          oid: row.quantumStatus === 'QUANTUM_VULNERABLE_LEGACY' ? '1.2.840.113549.1.1.1' : '2.16.840.1.101.3.4.4.3',
        },
        properties: [
          { name: 'host_appliance', value: row.osOrAppliance },
          { name: 'quantum_posture', value: row.quantumStatus },
          { name: 'remediation_target', value: row.targetMigration },
        ],
      })),
    };

    const jsonText = JSON.stringify(cbomPayload, null, 2);
    const filename = `aegiscore-cyclonedx-1.6-cbom-${exportedAt.slice(0, 10)}.json`;
    const blob = new Blob([jsonText], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);

    setCbomNotice(`Exported ${filename} (${CBOM_INVENTORY.length} crypto assets · CycloneDX 1.6 CBOM)`);
    window.setTimeout(() => setCbomNotice(null), 4000);
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-6">
      {/* Header & Interactive Mode Switcher */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">Quantum-Safe Research &amp; Engineering Workbench</span>
            <span aria-hidden="true">·</span>
            <span>NIST FIPS 203/204/205/206 + HQC</span>
            <span aria-hidden="true">·</span>
            <span>ETSI GS QKD 014/015/020 &amp; EuroQCI</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <Atom className="w-5 h-5 text-purple-400 shrink-0" />
            <span>Advanced Post-Quantum Cryptography (PQC) &amp; QKD Physics Lab</span>
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs shrink-0">
          {(
            [
              { id: 'pqc_suite', label: 'NIST PQC & HQC Suite', icon: Lock },
              { id: 'qkd_physics', label: 'QKD Physics & TF-QKD Lab', icon: Satellite },
              { id: 'mosca_cbom', label: 'HNDL Mosca & CycloneDX CBOM', icon: Layers },
              { id: 'research_refs', label: 'Standards & DOIs (6)', icon: BookOpen },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-purple-500/20 text-purple-200 font-semibold border border-purple-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* TAB 1: NIST PQC Suite + HQC Backup + Hybrid Combiner */}
      {activeTab === 'pqc_suite' && (
        <div className="space-y-6">
          {/* Hybrid CatKDF / HKDF-SHA384 Visual Pipeline */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 sm:p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="font-semibold text-slate-100 flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>Defense-in-Depth Triple-Hybrid Key Combiner (BSI TR-02102-1 CatKDF / HKDF-SHA384)</span>
              </div>
              <span className="font-mono text-[11px] text-emerald-400">
                Resilient if Classical, Lattice, OR Optical QKD Fails Independently
              </span>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-11 gap-2.5 items-center font-mono text-xs">
              <div className="lg:col-span-3 p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                <div className="text-[10px] text-sky-400 font-semibold">INPUT 01 · CLASSICAL ECDH</div>
                <div className="text-slate-100 font-bold">X25519 / P-384</div>
                <div className="text-[11px] text-slate-400">Decades of cryptanalytic validation</div>
              </div>
              <div className="lg:col-span-3 p-3 rounded-lg bg-slate-900 border border-purple-800/70 space-y-1">
                <div className="text-[10px] text-purple-400 font-semibold">INPUT 02 · NIST PQC KEM</div>
                <div className="text-slate-100 font-bold">ML-KEM-1024 / HQC-192</div>
                <div className="text-[11px] text-slate-400">FIPS 203 + IR 8545 non-lattice hedge</div>
              </div>
              <div className="lg:col-span-2 p-3 rounded-lg bg-slate-900 border border-emerald-800/70 space-y-1">
                <div className="text-[10px] text-emerald-400 font-semibold">INPUT 03 · QKD</div>
                <div className="text-slate-100 font-bold">ETSI 014 PSK</div>
                <div className="text-[11px] text-slate-400">256-bit optical key</div>
              </div>
              <div className="lg:col-span-3 p-3 rounded-lg bg-cyan-950/40 border border-cyan-700/70 space-y-1">
                <div className="text-[10px] text-cyan-300 font-semibold">OUTPUT · SESSION KEY</div>
                <div className="text-slate-100 font-bold">HKDF-SHA384 → AES-256-GCM</div>
                <div className="text-[11px] text-cyan-200/80">120s rekey · Zero HNDL exposure</div>
              </div>
            </div>
          </div>

          {/* Interactive Algorithm Cards + Byte-Size Chart & CLI Inspector */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
            <div className="xl:col-span-7 grid grid-cols-1 sm:grid-cols-2 gap-3">
              {PQC_ALGORITHM_SPECS.map((alg) => {
                const isSelected = alg.id === activeAlg.id;
                return (
                  <button
                    key={alg.id}
                    type="button"
                    onClick={() => setSelectedAlgId(alg.id)}
                    className={`text-left p-4 rounded-xl border transition-colors cursor-pointer space-y-2 ${
                      isSelected
                        ? 'bg-slate-950 border-purple-500/70 ring-1 ring-purple-500/30'
                        : 'bg-slate-950/70 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                      <span className="text-cyan-400 font-semibold">{alg.standard}</span>
                      <span className="text-purple-300 tabular-nums">{alg.nistCategory}</span>
                    </div>
                    <div className="text-sm font-bold text-slate-100">{alg.name}</div>
                    <div className="text-[11px] text-slate-400 font-mono">
                      {alg.family} · {alg.purpose}
                    </div>
                    <div className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-800/80 font-mono text-[11px] tabular-nums">
                      <div>
                        <span className="text-slate-500 block text-[10px]">Public Key</span>
                        <span className="text-slate-200 font-semibold">{alg.publicKeyBytes.toLocaleString()} B</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block text-[10px]">
                          {alg.purpose.startsWith('KEM') ? 'Ciphertext' : 'Signature'}
                        </span>
                        <span className="text-amber-300 font-semibold">
                          {alg.ciphertextOrSigBytes.toLocaleString()} B
                        </span>
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>

            <div className="xl:col-span-5 flex flex-col justify-between gap-4">
              {/* Byte Footprint Recharts BarChart */}
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-100">Wire Footprint Comparison (KB)</span>
                  <span className="font-mono text-[11px] text-slate-400">PK vs. Ciphertext / Sig</span>
                </div>
                <div className="h-[195px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={algSizeChartData} margin={{ top: 8, right: 8, left: -12, bottom: 2 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                      <XAxis
                        dataKey="name"
                        tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'JetBrains Mono, monospace' }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'JetBrains Mono, monospace' }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#020617',
                          borderColor: '#334155',
                          borderRadius: '0.5rem',
                          fontFamily: 'JetBrains Mono, monospace',
                          fontSize: '11px',
                        }}
                      />
                      <Legend wrapperStyle={{ fontSize: '11px', fontFamily: 'JetBrains Mono, monospace' }} />
                      <Bar dataKey="publicKeyKB" name="Public Key (KB)" fill="#38bdf8" radius={[3, 3, 0, 0]} />
                      <Bar dataKey="payloadKB" name="Ciphertext / Sig (KB)" fill="#a855f7" radius={[3, 3, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              {/* Production Config Snippet Inspector */}
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                    <Terminal className="w-4 h-4 text-purple-400 shrink-0" />
                    <span>{activeAlg.name} Production Config</span>
                  </div>
                  <button
                    type="button"
                    onClick={handleCopyCli}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
                  >
                    {copiedCli ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-cyan-400" />}
                    <span>{copiedCli ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">{activeAlg.useCase}</p>
                <pre className="bg-slate-900 border border-slate-800 rounded-lg p-3 font-mono text-[11px] text-cyan-200 overflow-x-auto leading-relaxed">
                  {activeAlg.cliConfig}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: Interactive QKD Optical Link Budget & Modality Physics Lab */}
      {activeTab === 'qkd_physics' && (
        <div className="space-y-5">
          {/* Modality Selector + Controls */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
            <div className="xl:col-span-8 flex flex-wrap gap-2">
              {QKD_MODALITIES.map((mod) => (
                <button
                  key={mod.id}
                  type="button"
                  onClick={() => setSelectedModality(mod.id)}
                  className={`px-3 py-2 rounded-lg border text-xs font-mono transition-colors cursor-pointer whitespace-nowrap ${
                    selectedModality === mod.id
                      ? 'bg-purple-500/20 border-purple-500/60 text-purple-200 font-semibold'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {mod.shortLabel}
                </button>
              ))}
            </div>

            <div className="xl:col-span-4 flex flex-wrap items-center justify-end gap-3 font-mono text-xs">
              <label className="flex items-center gap-2 text-slate-300">
                <Sliders className="w-3.5 h-3.5 text-cyan-400" />
                <span>Fiber Loss:</span>
                <input
                  type="range"
                  min={0.18}
                  max={0.28}
                  step={0.01}
                  value={fiberAttenuationDbKm}
                  onChange={(e) => setFiberAttenuationDbKm(Number(e.target.value))}
                  className="w-24 accent-cyan-400"
                />
                <span className="tabular-nums text-cyan-300 font-semibold">
                  {fiberAttenuationDbKm.toFixed(2)} dB/km
                </span>
              </label>

              <button
                type="button"
                onClick={() => setEveSpliceActive((v) => !v)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                  eveSpliceActive
                    ? 'bg-emerald-500 text-slate-950 border-emerald-400'
                    : 'bg-rose-950/70 text-rose-200 border-rose-700 hover:bg-rose-900'
                }`}
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>{eveSpliceActive ? 'Clear Eve Tap' : 'Inject Eve Splice'}</span>
              </button>
            </div>
          </div>

          {/* Active Modality Spec + Recharts Optical Link Budget Curve */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
            <div className="xl:col-span-8 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
                <div className="text-xs font-bold text-slate-100">
                  {activeModalitySpec.name} — Secure Key Rate (kbps) &amp; QBER (%) vs. Span
                </div>
                <span className="text-[11px] font-mono text-amber-300">
                  Shor-Preskill Abort Threshold: 11.0% QBER
                </span>
              </div>

              <div className="h-[275px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart data={qkdPhysicsCurve} margin={{ top: 10, right: 12, left: 0, bottom: 4 }}>
                    <defs>
                      <linearGradient id="qkdRateFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.48} />
                        <stop offset="95%" stopColor="#38bdf8" stopOpacity={0.03} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                    <XAxis
                      dataKey="distance"
                      tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                      tickLine={false}
                    />
                    <YAxis
                      yAxisId="rate"
                      tick={{ fill: '#38bdf8', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                      axisLine={false}
                      tickLine={false}
                      unit="k"
                    />
                    <YAxis
                      yAxisId="qber"
                      orientation="right"
                      domain={[0, 24]}
                      tick={{ fill: '#f43f5e', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                      axisLine={false}
                      tickLine={false}
                      unit="%"
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#020617',
                        borderColor: '#334155',
                        borderRadius: '0.5rem',
                        fontFamily: 'JetBrains Mono, monospace',
                        fontSize: '11px',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '11px', fontFamily: 'JetBrains Mono, monospace' }} />
                    <ReferenceLine
                      yAxisId="qber"
                      y={11}
                      stroke="#f59e0b"
                      strokeDasharray="4 4"
                      label={{ value: '11% QBER Abort', fill: '#fbbf24', fontSize: 10, position: 'insideTopRight' }}
                    />
                    <Area
                      yAxisId="rate"
                      type="monotone"
                      dataKey="secureRateKbps"
                      name="Secure Key Rate (kbps)"
                      stroke="#38bdf8"
                      strokeWidth={2}
                      fill="url(#qkdRateFill)"
                    />
                    <Line
                      yAxisId="qber"
                      type="monotone"
                      dataKey="qberPct"
                      name="Measured QBER (%)"
                      stroke="#f43f5e"
                      strokeWidth={2.2}
                      dot={{ r: 3 }}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-4">
              <div className="space-y-3">
                <div className="text-xs font-mono text-purple-400 font-semibold">
                  {activeModalitySpec.standardRef}
                </div>
                <h3 className="text-sm font-bold text-slate-100">{activeModalitySpec.name}</h3>
                <p className="text-xs text-slate-300 leading-relaxed">{activeModalitySpec.mechanism}</p>
                <p className="text-xs text-slate-400 leading-relaxed">{activeModalitySpec.summary}</p>

                <div className="grid grid-cols-2 gap-2.5 pt-2 border-t border-slate-800 font-mono text-xs tabular-nums">
                  <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                    <span className="text-[10px] text-slate-500 block">Max Repeaterless Span</span>
                    <span className="text-cyan-300 font-bold">{activeModalitySpec.maxDistanceKm} km</span>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                    <span className="text-[10px] text-slate-500 block">Detector Side-Channel</span>
                    <span
                      className={
                        activeModalitySpec.detectorSideChannelProof
                          ? 'text-emerald-400 font-bold'
                          : 'text-amber-300 font-bold'
                      }
                    >
                      {activeModalitySpec.detectorSideChannelProof ? 'Immune (MDI/TF)' : 'Trusted Rx Node'}
                    </span>
                  </div>
                </div>
              </div>

              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-300 space-y-1">
                <div className="font-semibold text-emerald-400 flex items-center gap-1.5">
                  <Radio className="w-3.5 h-3.5 shrink-0" />
                  <span>ANSSI / BSI Defense-in-Depth Rule</span>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Whenever optical QBER exceeds 11% or link loss cuts quantum sifting, AegisCore automatically sustains 400G DCI encryption via FIPS 203 ML-KEM-1024 + AES-256-GCM.
                </p>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Interactive Mosca's Inequality (HNDL) & CycloneDX 1.6 CBOM */}
      {activeTab === 'mosca_cbom' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
            {/* Mosca's Inequality Simulator */}
            <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-4 sm:p-5 space-y-4">
              <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
                <h3 className="text-sm font-bold text-slate-100">
                  Harvest-Now-Decrypt-Later (Mosca X + Y &gt; Z)
                </h3>
                <span
                  className={`text-xs font-mono font-bold ${
                    moscaExposed ? 'text-rose-400' : 'text-emerald-400'
                  }`}
                >
                  {moscaExposed ? `EXPOSED (+${moscaDeficitYears} yrs)` : `SAFE MARGIN (${Math.abs(moscaDeficitYears)} yrs)`}
                </span>
              </div>

              <div className="space-y-3 font-mono text-xs">
                <label className="block space-y-1">
                  <div className="flex justify-between text-slate-300">
                    <span>X · Data Confidentiality Shelf-Life</span>
                    <span className="text-cyan-300 font-bold tabular-nums">{shelfLifeX} years</span>
                  </div>
                  <input
                    type="range"
                    min={5}
                    max={30}
                    value={shelfLifeX}
                    onChange={(e) => setShelfLifeX(Number(e.target.value))}
                    className="w-full accent-cyan-400"
                  />
                </label>

                <label className="block space-y-1">
                  <div className="flex justify-between text-slate-300">
                    <span>Y · Enterprise Crypto Migration Window</span>
                    <span className="text-purple-300 font-bold tabular-nums">{migrationTimeY} years</span>
                  </div>
                  <input
                    type="range"
                    min={1}
                    max={8}
                    value={migrationTimeY}
                    onChange={(e) => setMigrationTimeY(Number(e.target.value))}
                    className="w-full accent-purple-400"
                  />
                </label>

                <label className="block space-y-1">
                  <div className="flex justify-between text-slate-300">
                    <span>Z · Cryptanalytically Relevant Quantum Computer</span>
                    <span className="text-amber-300 font-bold tabular-nums">{crqcHorizonZ} years</span>
                  </div>
                  <input
                    type="range"
                    min={6}
                    max={20}
                    value={crqcHorizonZ}
                    onChange={(e) => setCrqcHorizonZ(Number(e.target.value))}
                    className="w-full accent-amber-400"
                  />
                </label>
              </div>

              <div
                className={`p-3.5 rounded-lg border text-xs leading-relaxed ${
                  moscaExposed
                    ? 'bg-rose-950/35 border-rose-800 text-rose-200'
                    : 'bg-emerald-950/30 border-emerald-800 text-emerald-200'
                }`}
              >
                {moscaExposed ? (
                  <>
                    <strong>Immediate HNDL Breach Risk:</strong> Combined shelf-life and migration window ({moscaSum} yrs) exceeds the projected CRQC arrival ({crqcHorizonZ} yrs) by <strong>{moscaDeficitYears} years</strong>. Deploy hybrid ML-KEM-768/1024 on external TLS 1.3 and IKEv2 trunks immediately.
                  </>
                ) : (
                  <>
                    <strong>Controlled Transition Window:</strong> Current migration budget ({moscaSum} yrs) completes ahead of CRQC horizon ({crqcHorizonZ} yrs). Maintain CycloneDX CBOM audits and CNSA 2.0 2027 software-signing milestones.
                  </>
                )}
              </div>

              {/* CNSA 2.0 & EU Timeline Strip */}
              <div className="grid grid-cols-3 gap-2 pt-2 border-t border-slate-800 font-mono text-[11px] tabular-nums">
                <div className="p-2.5 rounded bg-slate-900 border border-slate-800">
                  <div className="text-cyan-400 font-bold">2026–2027</div>
                  <div className="text-slate-300 mt-0.5">CBOM + Hybrid TLS &amp; Signing</div>
                </div>
                <div className="p-2.5 rounded bg-slate-900 border border-slate-800">
                  <div className="text-purple-400 font-bold">2030</div>
                  <div className="text-slate-300 mt-0.5">NIST IR 8547 / EU RSA Deprecation</div>
                </div>
                <div className="p-2.5 rounded bg-slate-900 border border-slate-800">
                  <div className="text-emerald-400 font-bold">2033–2035</div>
                  <div className="text-slate-300 mt-0.5">CNSA 2.0 Full PQC Mandate</div>
                </div>
              </div>
            </div>

            {/* CycloneDX 1.6 CBOM Inventory + JSON Export */}
            <div className="xl:col-span-7 bg-slate-950 border border-slate-800 rounded-xl p-4 sm:p-5 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
                <div>
                  <div className="text-xs font-mono text-cyan-400 font-semibold">
                    OWASP CycloneDX 1.6 · Cryptographic Discovery
                  </div>
                  <h3 className="text-sm font-bold text-slate-100 mt-0.5">
                    Live Cryptography Bill of Materials (CBOM) Inventory
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={handleExportCbomJson}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export CycloneDX CBOM JSON</span>
                </button>
              </div>

              {cbomNotice && (
                <div className="px-3 py-2 rounded-lg bg-emerald-950/50 border border-emerald-700/70 text-emerald-200 text-xs font-mono flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>{cbomNotice}</span>
                </div>
              )}

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono tabular-nums border-collapse">
                  <thead className="text-[10px] uppercase text-slate-500 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-3">Subsystem</th>
                      <th className="py-2 px-2">Active Primitive</th>
                      <th className="py-2 px-2">Posture</th>
                      <th className="py-2 pl-2">Action / Target</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {CBOM_INVENTORY.map((item) => (
                      <tr key={item.bomRef} className="hover:bg-slate-900/60">
                        <td className="py-2.5 pr-3">
                          <div className="font-sans font-semibold text-slate-100">{item.component}</div>
                          <div className="text-[10px] text-slate-500">{item.osOrAppliance}</div>
                        </td>
                        <td className="py-2.5 px-2 text-slate-300">{item.algorithm}</td>
                        <td className="py-2.5 px-2 whitespace-nowrap">
                          {item.quantumStatus === 'QUANTUM_VULNERABLE_LEGACY' ? (
                            <span className="text-rose-400 font-semibold inline-flex items-center gap-1">
                              <ShieldAlert className="w-3.5 h-3.5" /> Legacy Risk
                            </span>
                          ) : (
                            <span className="text-emerald-400 font-semibold inline-flex items-center gap-1">
                              <ShieldCheck className="w-3.5 h-3.5" /> Quantum-Safe
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 pl-2 text-[11px] text-slate-400">{item.targetMigration}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: Peer-Reviewed Research, NIST FIPS, IETF RFCs & ETSI GS QKD Citations */}
      {activeTab === 'research_refs' && (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {RESEARCH_REFERENCES.map((ref) => (
            <article
              key={ref.code}
              className="bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-3"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2 text-xs font-mono">
                  <span className="text-cyan-400 font-bold">{ref.code}</span>
                  <span className="text-slate-500 tabular-nums">{ref.year}</span>
                </div>
                <h3 className="text-sm font-bold text-slate-100 leading-snug">{ref.title}</h3>
                <p className="text-xs text-slate-400 leading-relaxed">{ref.takeaway}</p>
              </div>
              <div className="pt-2.5 border-t border-slate-800/80 text-[11px] font-mono text-purple-300 break-words flex items-start gap-1.5">
                <FileCode2 className="w-3.5 h-3.5 shrink-0 mt-0.5 text-purple-400" />
                <span>{ref.identifier}</span>
              </div>
            </article>
          ))}
        </div>
      )}
    </section>
  );
};
