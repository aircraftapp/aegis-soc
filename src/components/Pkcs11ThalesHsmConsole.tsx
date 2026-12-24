import React, { useEffect, useMemo, useState } from 'react';
import {
  collection,
  doc,
  limit,
  onSnapshot,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  where,
} from 'firebase/firestore';
import {
  Activity,
  ArrowRight,
  Award,
  Check,
  CheckCircle2,
  Cloud,
  Copy,
  Cpu,
  Download,
  Eye,
  FileJson,
  Flame,
  KeyRound,
  Lock,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Thermometer,
  TrendingDown,
  TrendingUp,
  Zap,
} from 'lucide-react';
import {
  db,
  OperationType,
  handleFirestoreError,
  sanitizeFirestoreId,
  truncateString,
} from '../firebase';
import { useFirebase } from '../context/FirebaseContext';
import { useAccessControl } from '../context/AccessControlContext';
import {
  HsmKeyRotationAuditEntry,
  HsmPartitionZeroizationLog,
  HsmRotationStatus,
  HsmRotationTrigger,
  Pkcs11Mechanism,
  ThalesHsm7Node,
} from '../types/hsm';
import {
  HsmKeyRotationVerificationModal,
  ProofInspectorTab,
} from './HsmKeyRotationVerificationModal';
import { HsmArchitectureDiagramsPanel } from './HsmArchitectureDiagramsPanel';
import {
  exportVerifiedHsmProvenanceArtifact,
  HsmHealthSample,
  VerifiedHsmArtifactReceipt,
} from '../lib/hsmProvenanceExport';
import hsm7HardwareBlueprintImg from '../assets/images/thales_hsm7_appliance_blueprint_1798041909086.jpg';
import mldsaLatticeVisualImg from '../assets/images/mldsa65_lattice_provenance_visual_1798041909417.jpg';

const BOOTSTRAP_ADMIN_EMAIL = 'umoorjani.msv@gmail.com';

const MECHANISM_TO_SUITE: Record<Pkcs11Mechanism, string> = {
  CKM_ML_KEM_KEY_PAIR_GEN: 'FIPS 203 · ML-KEM-1024 (PQC KEM)',
  CKM_ML_DSA_KEY_PAIR_GEN: 'FIPS 204 · ML-DSA-65 (Dilithium)',
  CKM_SLH_DSA_KEY_PAIR_GEN: 'FIPS 205 · SLH-DSA-SHA2-256f',
  CKM_AES_KEY_WRAP_KWP: 'NIST SP 800-38F · AES-256-KWP',
  CKM_EC_EDWARDS_KEY_PAIR_GEN: 'RFC 8032 · Ed25519 Hybrid Seal',
};

const INITIAL_HSM7_NODES: ThalesHsm7Node[] = [
  {
    nodeId: 'HSM7-EU-PAR-01',
    hostname: 'oss-hsm-eu-vault01.aegiscore.eu',
    location: 'Paris La Défense · SecNumCloud Cage',
    role: 'Primary Root & PQC KEK',
    model: 'Nitrokey NetHSM v2 (Open-Source PKCS#11)',
    firmware: '7.8.4-PQC',
    slotId: '0x0001',
    partitionLabel: 'AEGIS_PQC_ROOT_PAR01',
    fipsLevel: 'FIPS 140-3 L3',
    haState: 'SYNCED',
    pedQuorum: '3-of-5 Shamir Quorum',
    tempCelsius: 38,
    batteryVolts: 3.12,
    wrapLatencyMs: 1.38,
    opsPerSec: 8420,
    activeKeyLabel: 'ML-KEM-1024-KEK-PRIMARY',
    activeFingerprint: 'sha256:8f4c1a9e...e72b90c4',
    rotationCount: 14,
    lastRotatedUtc: '2026-12-23T06:14:22Z',
    mlDsa65CertSerial: '08:E2:41:AF:90:1C:7B:01:PAR1',
    mlDsa65ChainVerified: true,
    zeroizationMeshArmed: true,
    zeroizationEventCount: 2,
    stateTransitionTick: 0,
  },
  {
    nodeId: 'HSM7-EU-FRA-02',
    hostname: 'oss-hsm-ha-standby02.aegiscore.eu',
    location: 'Frankfurt DE-CIX · BSI C5 Vault',
    role: 'Active HA Standby & Audit Signer',
    model: 'Nitrokey NetHSM v2 (Open-Source PKCS#11)',
    firmware: '7.8.4-PQC',
    slotId: '0x0002',
    partitionLabel: 'AEGIS_PQC_HA_FRA02',
    fipsLevel: 'FIPS 140-3 L3',
    haState: 'SYNCED',
    pedQuorum: '3-of-5 Shamir Quorum',
    tempCelsius: 36,
    batteryVolts: 3.1,
    wrapLatencyMs: 1.44,
    opsPerSec: 7960,
    activeKeyLabel: 'ML-DSA-65-ROOT-CA-EU',
    activeFingerprint: 'sha256:4b29d61f...9a12cc81',
    rotationCount: 11,
    lastRotatedUtc: '2026-12-23T04:48:09Z',
    mlDsa65CertSerial: '08:E2:41:AF:90:1C:7B:02:FRA2',
    mlDsa65ChainVerified: true,
    zeroizationMeshArmed: true,
    zeroizationEventCount: 1,
    stateTransitionTick: 0,
  },
  {
    nodeId: 'HSM7-EU-AMS-03',
    hostname: 'oss-hsm-ams-edge03.aegiscore.eu',
    location: 'Amsterdam Equinix AM5 · Edge Enclave',
    role: 'Edge mTLS & WireGuard Session Wrap',
    model: 'CrypTech Alpha Open-HSM (Open FPGA + STM32)',
    firmware: '7.8.3-PQC',
    slotId: '0x0003',
    partitionLabel: 'AEGIS_EDGE_SIGN_AMS03',
    fipsLevel: 'FIPS 140-3 L3',
    haState: 'NTLS_DRIFT',
    pedQuorum: '3-of-5 Shamir Quorum',
    tempCelsius: 42,
    batteryVolts: 3.04,
    wrapLatencyMs: 2.15,
    opsPerSec: 6120,
    activeKeyLabel: 'AES-256-KWP-WG-SESSION',
    activeFingerprint: 'sha256:d3e07b4a...51fc20e8',
    rotationCount: 9,
    lastRotatedUtc: '2026-12-22T22:15:40Z',
    mlDsa65CertSerial: '08:E2:41:AF:90:1C:7B:03:AMS3',
    mlDsa65ChainVerified: true,
    zeroizationMeshArmed: true,
    zeroizationEventCount: 1,
    stateTransitionTick: 0,
  },
  {
    nodeId: 'HSM7-EU-LUX-04',
    hostname: 'oss-hsm-lux-dr04.aegiscore.eu',
    location: 'Luxembourg Betzdorf · Sovereign DR',
    role: 'WORM Compliance & Cold Escrow',
    model: 'Nitrokey NetHSM v2 (Open-Source PKCS#11)',
    firmware: '7.8.4-PQC',
    slotId: '0x0004',
    partitionLabel: 'AEGIS_WORM_DR_LUX04',
    fipsLevel: 'FIPS 140-3 L3',
    haState: 'SYNCED',
    pedQuorum: '3-of-5 Shamir Quorum',
    tempCelsius: 35,
    batteryVolts: 3.14,
    wrapLatencyMs: 1.41,
    opsPerSec: 7310,
    activeKeyLabel: 'SLH-DSA-WORM-AUDIT-SIGNER',
    activeFingerprint: 'sha256:1c7a90e2...6b83fd19',
    rotationCount: 7,
    lastRotatedUtc: '2026-12-22T18:05:11Z',
    mlDsa65CertSerial: '08:E2:41:AF:90:1C:7B:04:LUX4',
    mlDsa65ChainVerified: true,
    zeroizationMeshArmed: true,
    zeroizationEventCount: 1,
    stateTransitionTick: 0,
  },
];

const INITIAL_ZEROIZATION_LOGS: HsmPartitionZeroizationLog[] = [
  {
    zeroizeId: 'HSMZRO-2026-019',
    hsmNodeId: 'HSM7-EU-PAR-01',
    hsmHostname: 'oss-hsm-eu-vault01.aegiscore.eu',
    slotId: '0x0001',
    partitionLabel: 'AEGIS_PQC_ROOT_PAR01',
    trigger: 'KEY_EPOCH_SCRUB',
    sanitizationMethod: '3-Pass Hardware SRAM Wipe + Retired KEK Slot Destruction',
    nistStandard: 'NIST SP 800-88 Rev. 1 Purge · FIPS 140-3 L3',
    clearedKeyHandles: 6,
    residualEntropyBits: '0.000 bits (0x00 verified)',
    witnessQuorum: '3-of-5 Shamir M-of-N Quorum · CISO + SecOps + GRC',
    actorEmail: 'ciso.approver@aegiscore.eu',
    occurredAtUtc: '2026-12-23T06:14:25Z',
    verifiedSha256: 'sha256:7d3b4e119a80c5f2...01a94e7c',
    outcome: 'VERIFIED_ZEROIZED',
  },
  {
    zeroizeId: 'HSMZRO-2026-018',
    hsmNodeId: 'HSM7-EU-FRA-02',
    hsmHostname: 'oss-hsm-ha-standby02.aegiscore.eu',
    slotId: '0x0002',
    partitionLabel: 'AEGIS_PQC_HA_FRA02',
    trigger: 'FIPS_TAMPER_MESH_TEST',
    sanitizationMethod: 'Standby Partition Voltage-Mesh Tamper Response Drill',
    nistStandard: 'FIPS 140-3 §7.8 Zeroization · BSI C5 CRY-04',
    clearedKeyHandles: 2,
    residualEntropyBits: '0.000 bits (0x00 verified)',
    witnessQuorum: '3-of-5 Shamir M-of-N Quorum · Quarterly BSI C5 Audit',
    actorEmail: 'marcus.vance@aegiscore.eu',
    occurredAtUtc: '2026-12-21T14:22:10Z',
    verifiedSha256: 'sha256:3c91a4b28e0f126d...88e310ba',
    outcome: 'STANDBY_DRILL_PASSED',
  },
  {
    zeroizeId: 'HSMZRO-2026-017',
    hsmNodeId: 'HSM7-EU-AMS-03',
    hsmHostname: 'oss-hsm-ams-edge03.aegiscore.eu',
    slotId: '0x0003',
    partitionLabel: 'AEGIS_EDGE_SIGN_AMS03',
    trigger: 'KEY_EPOCH_SCRUB',
    sanitizationMethod: 'Ephemeral WireGuard AES-256-KWP Session Buffer Zeroize',
    nistStandard: 'NIST SP 800-88 Rev. 1 Purge · DORA Art. 9',
    clearedKeyHandles: 12,
    residualEntropyBits: '0.000 bits (0x00 verified)',
    witnessQuorum: '2-of-3 Edge Partition Officer · Automated Scrub',
    actorEmail: 'netops.lead@aegiscore.eu',
    occurredAtUtc: '2026-12-20T22:15:48Z',
    verifiedSha256: 'sha256:9a04f7c16b2d8e39...44c912fe',
    outcome: 'VERIFIED_ZEROIZED',
  },
  {
    zeroizeId: 'HSMZRO-2026-016',
    hsmNodeId: 'HSM7-EU-LUX-04',
    hsmHostname: 'oss-hsm-lux-dr04.aegiscore.eu',
    slotId: '0x0004',
    partitionLabel: 'AEGIS_WORM_DR_LUX04',
    trigger: 'DECOMMISSION_PURGE',
    sanitizationMethod: 'Retired RSA-2048 Legacy Partition Full Cryptographic Erase',
    nistStandard: 'NIST SP 800-88 Rev. 1 Purge · ANSSI PQC Cutover',
    clearedKeyHandles: 18,
    residualEntropyBits: '0.000 bits (0x00 verified)',
    witnessQuorum: '3-of-5 Shamir M-of-N Quorum · External eIDAS Auditor',
    actorEmail: 'auditor.dora@aegiscore.eu',
    occurredAtUtc: '2026-12-18T11:40:03Z',
    verifiedSha256: 'sha256:5b18c2e7a49f01d3...71f0e842',
    outcome: 'VERIFIED_ZEROIZED',
  },
];

const SEED_ROTATION_LOGS: HsmKeyRotationAuditEntry[] = [
  {
    id: 'HSMROT-SEED-001',
    ownerId: 'seed',
    logId: 'HSMROT-SEED-001',
    hsmNodeId: 'HSM7-EU-PAR-01',
    hsmHostname: 'oss-hsm-eu-vault01.aegiscore.eu',
    slotId: '0x0001',
    keyLabel: 'ML-KEM-1024-KEK-PRIMARY',
    pkcs11Mechanism: 'CKM_ML_KEM_KEY_PAIR_GEN',
    algorithmSuite: MECHANISM_TO_SUITE.CKM_ML_KEM_KEY_PAIR_GEN,
    previousFingerprint: 'sha256:2a91e4bc...10df884a',
    newFingerprint: 'sha256:8f4c1a9e...e72b90c4',
    rotationTrigger: 'PED_QUORUM_CEREMONY',
    quorumAttestation: '3-of-5 Shamir M-of-N Quorum · CISO + SecOps + GRC',
    actorEmail: 'ciso.approver@aegiscore.eu',
    status: 'DUAL_CUSTODY_VERIFIED',
    occurredAtUtc: '2026-12-23T06:14:22Z',
    persistedInFirestore: false,
  },
  {
    id: 'HSMROT-SEED-002',
    ownerId: 'seed',
    logId: 'HSMROT-SEED-002',
    hsmNodeId: 'HSM7-EU-FRA-02',
    hsmHostname: 'oss-hsm-ha-standby02.aegiscore.eu',
    slotId: '0x0002',
    keyLabel: 'ML-DSA-65-ROOT-CA-EU',
    pkcs11Mechanism: 'CKM_ML_DSA_KEY_PAIR_GEN',
    algorithmSuite: MECHANISM_TO_SUITE.CKM_ML_DSA_KEY_PAIR_GEN,
    previousFingerprint: 'sha256:9d03ab12...7c34ae09',
    newFingerprint: 'sha256:4b29d61f...9a12cc81',
    rotationTrigger: 'SCHEDULED_90D',
    quorumAttestation: '3-of-5 Shamir M-of-N Quorum · Automated DORA 90d Policy',
    actorEmail: 'marcus.vance@aegiscore.eu',
    status: 'ATTESTED',
    occurredAtUtc: '2026-12-23T04:48:09Z',
    persistedInFirestore: false,
  },
  {
    id: 'HSMROT-SEED-003',
    ownerId: 'seed',
    logId: 'HSMROT-SEED-003',
    hsmNodeId: 'HSM7-EU-AMS-03',
    hsmHostname: 'oss-hsm-ams-edge03.aegiscore.eu',
    slotId: '0x0003',
    keyLabel: 'AES-256-KWP-WG-SESSION',
    pkcs11Mechanism: 'CKM_AES_KEY_WRAP_KWP',
    algorithmSuite: MECHANISM_TO_SUITE.CKM_AES_KEY_WRAP_KWP,
    previousFingerprint: 'sha256:77bc18d9...02a49f3e',
    newFingerprint: 'sha256:d3e07b4a...51fc20e8',
    rotationTrigger: 'MANUAL_OPERATOR',
    quorumAttestation: '2-of-3 Edge Partition Officer · NTLS Sync Queued',
    actorEmail: 'netops.lead@aegiscore.eu',
    status: 'HA_SYNC_PENDING',
    occurredAtUtc: '2026-12-22T22:15:40Z',
    persistedInFirestore: false,
  },
  {
    id: 'HSMROT-SEED-004',
    ownerId: 'seed',
    logId: 'HSMROT-SEED-004',
    hsmNodeId: 'HSM7-EU-LUX-04',
    hsmHostname: 'oss-hsm-lux-dr04.aegiscore.eu',
    slotId: '0x0004',
    keyLabel: 'SLH-DSA-WORM-AUDIT-SIGNER',
    pkcs11Mechanism: 'CKM_SLH_DSA_KEY_PAIR_GEN',
    algorithmSuite: MECHANISM_TO_SUITE.CKM_SLH_DSA_KEY_PAIR_GEN,
    previousFingerprint: 'sha256:5e21cf08...89d014bc',
    newFingerprint: 'sha256:1c7a90e2...6b83fd19',
    rotationTrigger: 'PED_QUORUM_CEREMONY',
    quorumAttestation: '3-of-5 Shamir M-of-N Quorum · eIDAS Judicial Archive Seal',
    actorEmail: 'auditor.dora@aegiscore.eu',
    status: 'DUAL_CUSTODY_VERIFIED',
    occurredAtUtc: '2026-12-22T18:05:11Z',
    persistedInFirestore: false,
  },
];

function generateFingerprint(): string {
  const hex = () =>
    Math.floor(Math.random() * 0xffffffff)
      .toString(16)
      .padStart(8, '0');
  return `sha256:${hex()}...${hex()}`;
}

function getDefaultMechanismForKey(keyLabel: string): Pkcs11Mechanism {
  if (keyLabel.includes('ML-DSA')) return 'CKM_ML_DSA_KEY_PAIR_GEN';
  if (keyLabel.includes('SLH-DSA')) return 'CKM_SLH_DSA_KEY_PAIR_GEN';
  if (keyLabel.includes('AES')) return 'CKM_AES_KEY_WRAP_KWP';
  return 'CKM_ML_KEM_KEY_PAIR_GEN';
}


function computePreciseNodeHealth(node: ThalesHsm7Node): number {
  if (node.haState === 'ZEROIZING') return 94.0;
  if (node.haState === 'ROTATING') return 96.2;
  if (node.haState === 'NTLS_DRIFT') {
    return Number(
      Math.max(78.5, Math.min(86.4, 84.8 - (node.wrapLatencyMs - 1.9) * 2.1)).toFixed(1)
    );
  }
  const tempPenalty = Math.max(0, (node.tempCelsius - 36) * 0.22);
  const latencyPenalty = Math.max(0, (node.wrapLatencyMs - 1.32) * 2.4);
  return Number(Math.max(93.2, Math.min(99.9, 99.8 - tempPenalty - latencyPenalty)).toFixed(1));
}

function seedInitialHealthHistory(nodes: ThalesHsm7Node[]): Record<string, HsmHealthSample[]> {
  const nowMs = Date.now();
  const out: Record<string, HsmHealthSample[]> = {};
  nodes.forEach((node, nIdx) => {
    const baseHealth = computePreciseNodeHealth(node);
    const samples: HsmHealthSample[] = [];
    let prevHealth = baseHealth;
    for (let i = 11; i >= 0; i--) {
      const wave = Math.sin((i + nIdx * 1.7) * 0.9) * (node.haState === 'NTLS_DRIFT' ? 1.1 : 0.45);
      const score = Number(Math.max(76, Math.min(99.9, baseHealth + wave)).toFixed(1));
      const delta = i === 11 ? 0 : Number((score - prevHealth).toFixed(1));
      prevHealth = score;
      samples.push({
        seq: 12 - i,
        timestampUtc: new Date(nowMs - i * 2600).toISOString(),
        healthScore: score,
        healthDelta: delta,
        wrapLatencyMs: Number(Math.max(1.18, node.wrapLatencyMs - wave * 0.08).toFixed(2)),
        opsPerSec: Math.round(node.opsPerSec + wave * 190),
        tempCelsius: node.tempCelsius,
      });
    }
    out[node.nodeId] = samples;
  });
  return out;
}

interface Pkcs11ThalesHsmConsoleProps {
  compact?: boolean;
}

export const Pkcs11ThalesHsmConsole: React.FC<Pkcs11ThalesHsmConsoleProps> = ({
  compact = false,
}) => {
  const { user } = useFirebase();
  const { activeSubject, recordGovernanceEvent } = useAccessControl();

  const [hsmNodes, setHsmNodes] = useState<ThalesHsm7Node[]>(INITIAL_HSM7_NODES);
  const [firestoreLogs, setFirestoreLogs] = useState<HsmKeyRotationAuditEntry[]>([]);
  const [sessionLogs, setSessionLogs] = useState<HsmKeyRotationAuditEntry[]>([]);
  const [zeroizationLogs, setZeroizationLogs] = useState<HsmPartitionZeroizationLog[]>(
    INITIAL_ZEROIZATION_LOGS
  );
  const [flashingNodeId, setFlashingNodeId] = useState<string | null>(null);
  const [selectedNodeFilter, setSelectedNodeFilter] = useState<string>('ALL');
  const [mechanismFilter, setMechanismFilter] = useState<'ALL' | Pkcs11Mechanism>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [logFilterTick, setLogFilterTick] = useState(0);
  const [showCeremonyForm, setShowCeremonyForm] = useState(false);
  const [isRotating, setIsRotating] = useState(false);
  const [actionFeedback, setActionFeedback] = useState<string | null>(null);
  const [csvExportedCount, setCsvExportedCount] = useState<number | null>(null);

  // Real-time Health Fluctuation Telemetry Ticker State
  const [isTelemetryLive, setIsTelemetryLive] = useState(true);
  const [telemetryTickCount, setTelemetryTickCount] = useState(12);
  const [healthHistoryByNode, setHealthHistoryByNode] = useState<
    Record<string, HsmHealthSample[]>
  >(() => seedInitialHealthHistory(INITIAL_HSM7_NODES));
  const [pulseWaveTickByNode, setPulseWaveTickByNode] = useState<Record<string, number>>({});

  // Verified Cryptographic Provenance & ML-DSA-65 JSON Artifact Export State
  const [isExportingJson, setIsExportingJson] = useState(false);
  const [verifiedArtifactReceipt, setVerifiedArtifactReceipt] =
    useState<VerifiedHsmArtifactReceipt | null>(null);
  const [copiedReceiptHash, setCopiedReceiptHash] = useState(false);

  // Verification Modal & Cryptographic Proof Inspector State
  const [verificationModalOpen, setVerificationModalOpen] = useState(false);
  const [verificationModalTab, setVerificationModalTab] = useState<ProofInspectorTab>('provenance');
  const [inspectNodeId, setInspectNodeId] = useState<string | null>(null);
  const [inspectLogEntry, setInspectLogEntry] = useState<HsmKeyRotationAuditEntry | null>(null);

  // Rotation Ceremony Form State
  const [ceremonyNodeId, setCeremonyNodeId] = useState<string>(INITIAL_HSM7_NODES[0].nodeId);
  const [ceremonyKeyLabel, setCeremonyKeyLabel] = useState<string>(
    INITIAL_HSM7_NODES[0].activeKeyLabel
  );
  const [ceremonyMechanism, setCeremonyMechanism] =
    useState<Pkcs11Mechanism>('CKM_ML_KEM_KEY_PAIR_GEN');
  const [ceremonyTrigger, setCeremonyTrigger] =
    useState<HsmRotationTrigger>('PED_QUORUM_CEREMONY');
  const [ceremonyQuorum, setCeremonyQuorum] = useState<string>(
    '3-of-5 Shamir M-of-N Quorum · Dual Custody Attested'
  );

  const canSyncFirestore = Boolean(user && user.emailVerified);

  // Real-time Firestore listener for /hsmKeyRotationLogs (owner-scoped, limit 50)
  useEffect(() => {
    if (!canSyncFirestore || !user) {
      setFirestoreLogs([]);
      return;
    }

    const isBootstrapAdmin =
      user.email?.toLowerCase() === BOOTSTRAP_ADMIN_EMAIL.toLowerCase();
    const colRef = collection(db, 'hsmKeyRotationLogs');
    const q = isBootstrapAdmin
      ? query(colRef, orderBy('createdAt', 'desc'), limit(50))
      : query(
          colRef,
          where('ownerId', '==', user.uid),
          orderBy('createdAt', 'desc'),
          limit(50)
        );

    const unsubscribe = onSnapshot(
      q,
      (snapshot) => {
        const mapped: HsmKeyRotationAuditEntry[] = snapshot.docs.map((docSnap) => {
          const d = docSnap.data();
          const ts =
            d.createdAt && typeof d.createdAt.toDate === 'function'
              ? d.createdAt.toDate().toISOString()
              : new Date().toISOString();
          return {
            id: docSnap.id,
            ownerId: String(d.ownerId ?? ''),
            logId: String(d.logId ?? docSnap.id),
            hsmNodeId: String(d.hsmNodeId ?? ''),
            hsmHostname: String(d.hsmHostname ?? ''),
            slotId: String(d.slotId ?? '0x0001'),
            keyLabel: String(d.keyLabel ?? ''),
            pkcs11Mechanism: (d.pkcs11Mechanism as Pkcs11Mechanism) ?? 'CKM_ML_KEM_KEY_PAIR_GEN',
            algorithmSuite: String(d.algorithmSuite ?? ''),
            previousFingerprint: String(d.previousFingerprint ?? ''),
            newFingerprint: String(d.newFingerprint ?? ''),
            rotationTrigger: (d.rotationTrigger as HsmRotationTrigger) ?? 'MANUAL_OPERATOR',
            quorumAttestation: String(d.quorumAttestation ?? ''),
            actorEmail: String(d.actorEmail ?? ''),
            status: (d.status as HsmRotationStatus) ?? 'ATTESTED',
            occurredAtUtc: ts,
            persistedInFirestore: true,
          };
        });
        setFirestoreLogs(mapped);
      },
      (err) => {
        console.warn('[Pkcs11ThalesHsmConsole] Firestore listener warning:', err.message);
      }
    );

    return () => unsubscribe();
  }, [canSyncFirestore, user]);

  // Trigger chronological animation tick whenever log filters change
  useEffect(() => {
    setLogFilterTick((prev) => prev + 1);
  }, [selectedNodeFilter, mechanismFilter, searchQuery]);

  useEffect(() => {
    if (!actionFeedback) return;
    const t = window.setTimeout(() => setActionFeedback(null), 4200);
    return () => window.clearTimeout(t);
  }, [actionFeedback]);

  useEffect(() => {
    if (csvExportedCount === null) return;
    const t = window.setTimeout(() => setCsvExportedCount(null), 2600);
    return () => window.clearTimeout(t);
  }, [csvExportedCount]);

  // Real-Time Health Fluctuation Telemetry Stream for Open-Source HSM (NetHSM / CrypTech) HA Cluster Cards
  useEffect(() => {
    if (!isTelemetryLive) return;
    const intervalId = window.setInterval(() => {
      const nowIso = new Date().toISOString();
      setTelemetryTickCount((prevTick) => {
        const nextTick = prevTick + 1;

        setHsmNodes((prevNodes) => {
          const updatedNodes = prevNodes.map((node, idx) => {
            if (node.haState === 'ROTATING' || node.haState === 'ZEROIZING') {
              return node;
            }
            const phase = (nextTick + idx * 1.9) * 0.75;
            const isDrift = node.haState === 'NTLS_DRIFT';
            const latDelta = Number((Math.sin(phase) * (isDrift ? 0.11 : 0.045)).toFixed(2));
            const nextLatency = Number(
              Math.max(
                isDrift ? 1.85 : 1.24,
                Math.min(isDrift ? 2.55 : 1.68, node.wrapLatencyMs + latDelta)
              ).toFixed(2)
            );
            const opsJitter = Math.round(Math.cos(phase * 1.15) * (isDrift ? 240 : 185));
            const nextOps = Math.max(
              7200,
              Math.min(18900, node.opsPerSec + opsJitter)
            );
            const tempStep = nextTick % 4 === idx % 4 ? (Math.sin(phase) >= 0 ? 1 : -1) : 0;
            const nextTemp = Math.max(35, Math.min(isDrift ? 44 : 40, node.tempCelsius + tempStep));
            return {
              ...node,
              wrapLatencyMs: nextLatency,
              opsPerSec: nextOps,
              tempCelsius: nextTemp,
            };
          });

          setHealthHistoryByNode((prevHistory) => {
            const nextHistory: Record<string, HsmHealthSample[]> = { ...prevHistory };
            const bumpedPulseNodes: string[] = [];

            updatedNodes.forEach((node) => {
              const existing = prevHistory[node.nodeId] ?? [];
              const lastSample = existing[existing.length - 1];
              const preciseScore = computePreciseNodeHealth(node);
              const delta = lastSample
                ? Number((preciseScore - lastSample.healthScore).toFixed(1))
                : 0;
              if (Math.abs(delta) >= 0.1 || node.haState === 'NTLS_DRIFT') {
                bumpedPulseNodes.push(node.nodeId);
              }
              const nextSample: HsmHealthSample = {
                seq: nextTick,
                timestampUtc: nowIso,
                healthScore: preciseScore,
                healthDelta: delta,
                wrapLatencyMs: node.wrapLatencyMs,
                opsPerSec: node.opsPerSec,
                tempCelsius: node.tempCelsius,
              };
              nextHistory[node.nodeId] = [...existing.slice(-13), nextSample];
            });

            if (bumpedPulseNodes.length > 0) {
              setPulseWaveTickByNode((prevPulse) => {
                const updated = { ...prevPulse };
                bumpedPulseNodes.forEach((id) => {
                  updated[id] = (updated[id] ?? 0) + 1;
                });
                return updated;
              });
            }

            return nextHistory;
          });

          return updatedNodes;
        });

        return nextTick;
      });
    }, 2600);

    return () => window.clearInterval(intervalId);
  }, [isTelemetryLive]);

  const allRotationLogs = useMemo(() => {
    const merged = [...firestoreLogs, ...sessionLogs, ...SEED_ROTATION_LOGS];
    const seen = new Set<string>();
    return merged.filter((item) => {
      if (seen.has(item.logId)) return false;
      seen.add(item.logId);
      return true;
    });
  }, [firestoreLogs, sessionLogs]);

  const filteredRotationLogs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return allRotationLogs.filter((entry) => {
      if (selectedNodeFilter !== 'ALL' && entry.hsmNodeId !== selectedNodeFilter) return false;
      if (mechanismFilter !== 'ALL' && entry.pkcs11Mechanism !== mechanismFilter) return false;
      if (!q) return true;
      return (
        entry.logId.toLowerCase().includes(q) ||
        entry.hsmHostname.toLowerCase().includes(q) ||
        entry.keyLabel.toLowerCase().includes(q) ||
        entry.pkcs11Mechanism.toLowerCase().includes(q) ||
        entry.algorithmSuite.toLowerCase().includes(q) ||
        entry.quorumAttestation.toLowerCase().includes(q) ||
        entry.actorEmail.toLowerCase().includes(q) ||
        entry.newFingerprint.toLowerCase().includes(q)
      );
    });
  }, [allRotationLogs, selectedNodeFilter, mechanismFilter, searchQuery]);

  const clusterMetrics = useMemo(() => {
    const syncedCount = hsmNodes.filter((n) => n.haState === 'SYNCED').length;
    const driftCount = hsmNodes.filter((n) => n.haState === 'NTLS_DRIFT').length;
    const totalOps = hsmNodes.reduce((acc, n) => acc + n.opsPerSec, 0);
    const avgLatency =
      hsmNodes.reduce((acc, n) => acc + n.wrapLatencyMs, 0) / Math.max(hsmNodes.length, 1);
    return {
      syncedCount,
      driftCount,
      totalOps,
      avgLatency: avgLatency.toFixed(2),
    };
  }, [hsmNodes]);

  const inspectedNode = useMemo(
    () => hsmNodes.find((n) => n.nodeId === inspectNodeId) ?? null,
    [hsmNodes, inspectNodeId]
  );

  const openVerificationForNode = (
    node: ThalesHsm7Node,
    tab: ProofInspectorTab = 'provenance'
  ) => {
    const latestNodeLog =
      allRotationLogs.find((entry) => entry.hsmNodeId === node.nodeId) ?? null;
    setInspectNodeId(node.nodeId);
    setInspectLogEntry(latestNodeLog);
    setVerificationModalTab(tab);
    setVerificationModalOpen(true);
  };

  const openVerificationForLog = (
    entry: HsmKeyRotationAuditEntry,
    tab: ProofInspectorTab = 'provenance'
  ) => {
    setInspectNodeId(entry.hsmNodeId);
    setInspectLogEntry(entry);
    setVerificationModalTab(tab);
    setVerificationModalOpen(true);
  };

  const runZeroizationDrill = async (targetNode: ThalesHsm7Node) => {
    setIsRotating(true);
    const nowIso = new Date().toISOString();
    const zeroizeId = `ZERO-${Date.now().toString(36).toUpperCase().slice(-6)}-${targetNode.nodeId.slice(-2)}`;
    const preDigest = generateFingerprint();
    const proofHash = generateFingerprint();

    // Stage 1: Smooth transition into ZEROIZING crimson pulsing ring & orbital sweep
    setHsmNodes((prev) =>
      prev.map((n) =>
        n.nodeId === targetNode.nodeId
          ? {
              ...n,
              haState: 'ZEROIZING',
              stateTransitionTick: (n.stateTransitionTick ?? 0) + 1,
            }
          : n
      )
    );

    await new Promise<void>((resolve) => {
      window.setTimeout(resolve, 680);
    });

    // Stage 2: Settle back into HA SYNCED after standby shadow-slot zeroization drill
    setFlashingNodeId(targetNode.nodeId);
    window.setTimeout(() => setFlashingNodeId(null), 1300);

    const drillDurationMs = Number((10.4 + Math.random() * 4.2).toFixed(1));
    const actorEmail = user?.email ?? activeSubject?.email ?? 'ciso.approver@aegiscore.eu';
    const newLog: HsmPartitionZeroizationLog = {
      zeroizeId,
      hsmNodeId: targetNode.nodeId,
      hsmHostname: targetNode.hostname,
      slotId: targetNode.slotId,
      partitionLabel: `${targetNode.partitionLabel} (Standby Shadow Slot)`,
      trigger: 'FIPS_TAMPER_MESH_TEST',
      sanitizationMethod: `3-Pass Cryptographic SRAM Overwrite + Active Tamper Mesh (${drillDurationMs}ms)`,
      nistStandard: 'FIPS 140-3 Level 3 · NIST SP 800-88 Rev.1 Purge',
      clearedKeyHandles: 48,
      residualEntropyBits: '0.000 bits',
      witnessQuorum: `${targetNode.pedQuorum} + Security Officer Dual-Custody`,
      actorEmail,
      occurredAtUtc: nowIso,
      verifiedSha256: proofHash,
      outcome: 'STANDBY_DRILL_PASSED',
    };

    setZeroizationLogs((prev) => [newLog, ...prev]);
    setHsmNodes((prev) =>
      prev.map((n) =>
        n.nodeId === targetNode.nodeId
          ? {
              ...n,
              haState: 'SYNCED',
              zeroizationEventCount: n.zeroizationEventCount + 1,
              stateTransitionTick: (n.stateTransitionTick ?? 0) + 1,
            }
          : n
      )
    );

    recordGovernanceEvent({
      eventType: 'ABAC_CONDITION_CHANGE',
      severity: 'ELEVATED',
      targetPrincipal: `${targetNode.hostname} · ${targetNode.partitionLabel}`,
      previousState: `Standby Shadow Slot · ${preDigest}`,
      newState: `STANDBY_DRILL_PASSED (0.000 bits) · ${proofHash}`,
      summary: `FIPS 140-3 L3 / NIST SP 800-88 Purge zeroization drill verified on ${targetNode.nodeId} (${newLog.clearedKeyHandles} key handles cleared in ${drillDurationMs}ms).`,
      policyRef: 'FIPS 140-3 L3 · NIST SP 800-88 · ANSSI SecNumCloud',
    });

    setActionFeedback(
      `Zeroization drill verified on ${targetNode.nodeId} (${newLog.zeroizeId}) — 0.000 residual bits in ${drillDurationMs}ms.`
    );
    setIsRotating(false);
  };

  const executeKeyRotation = async (params: {
    nodeId: string;
    keyLabel: string;
    mechanism: Pkcs11Mechanism;
    trigger: HsmRotationTrigger;
    quorum: string;
    openModalAfter?: boolean;
  }) => {
    const targetNode = hsmNodes.find((n) => n.nodeId === params.nodeId);
    if (!targetNode) return;

    setIsRotating(true);
    const prevFp = targetNode.activeFingerprint;
    const nextFp = generateFingerprint();
    const nowIso = new Date().toISOString();
    const logId = sanitizeFirestoreId(
      `HSMROT-${Date.now().toString(36).toUpperCase()}-${Math.floor(100 + Math.random() * 899)}`
    );
    const actorEmail =
      user?.email ?? activeSubject?.email ?? 'ciso.approver@aegiscore.eu';
    const nextStatus: HsmRotationStatus =
      params.trigger === 'PED_QUORUM_CEREMONY' ? 'DUAL_CUSTODY_VERIFIED' : 'ATTESTED';

    // Stage 1: Enter smooth ROTATING cyan pulsing health-ring state
    setHsmNodes((prev) =>
      prev.map((n) =>
        n.nodeId === targetNode.nodeId
          ? {
              ...n,
              haState: 'ROTATING',
              stateTransitionTick: (n.stateTransitionTick ?? 0) + 1,
            }
          : n
      )
    );

    await new Promise<void>((resolve) => {
      window.setTimeout(resolve, 480);
    });

    // Stage 2: Settle smoothly into HA SYNCED with updated fingerprint & telemetry swap
    setFlashingNodeId(targetNode.nodeId);
    window.setTimeout(() => setFlashingNodeId(null), 1300);

    setHsmNodes((prev) =>
      prev.map((n) =>
        n.nodeId === targetNode.nodeId
          ? {
              ...n,
              haState: 'SYNCED',
              activeKeyLabel: params.keyLabel,
              activeFingerprint: nextFp,
              rotationCount: n.rotationCount + 1,
              lastRotatedUtc: nowIso,
              wrapLatencyMs: Number(Math.max(1.25, n.wrapLatencyMs - 0.08).toFixed(2)),
              stateTransitionTick: (n.stateTransitionTick ?? 0) + 1,
            }
          : n
      )
    );

    const newEntry: HsmKeyRotationAuditEntry = {
      id: logId,
      ownerId: user?.uid ?? 'session',
      logId,
      hsmNodeId: targetNode.nodeId,
      hsmHostname: targetNode.hostname,
      slotId: targetNode.slotId,
      keyLabel: truncateString(params.keyLabel.trim() || targetNode.activeKeyLabel, 96),
      pkcs11Mechanism: params.mechanism,
      algorithmSuite: MECHANISM_TO_SUITE[params.mechanism],
      previousFingerprint: prevFp,
      newFingerprint: nextFp,
      rotationTrigger: params.trigger,
      quorumAttestation: truncateString(params.quorum.trim() || '3-of-5 Shamir M-of-N Quorum', 96),
      actorEmail: truncateString(actorEmail, 160),
      status: nextStatus,
      occurredAtUtc: nowIso,
      persistedInFirestore: false,
    };

    // Persist to immutable Firestore collection #22 /hsmKeyRotationLogs/{logId} when signed in
    if (canSyncFirestore && user) {
      try {
        await setDoc(doc(db, 'hsmKeyRotationLogs', logId), {
          ownerId: user.uid,
          logId,
          hsmNodeId: newEntry.hsmNodeId,
          hsmHostname: newEntry.hsmHostname,
          slotId: newEntry.slotId,
          keyLabel: newEntry.keyLabel,
          pkcs11Mechanism: newEntry.pkcs11Mechanism,
          algorithmSuite: newEntry.algorithmSuite,
          previousFingerprint: newEntry.previousFingerprint,
          newFingerprint: newEntry.newFingerprint,
          rotationTrigger: newEntry.rotationTrigger,
          quorumAttestation: newEntry.quorumAttestation,
          actorEmail: newEntry.actorEmail,
          status: newEntry.status,
          createdAt: serverTimestamp(),
        });
        newEntry.persistedInFirestore = true;
      } catch (err) {
        handleFirestoreError(err, OperationType.CREATE, `hsmKeyRotationLogs/${logId}`);
        setSessionLogs((prev) => [newEntry, ...prev]);
      }
    } else {
      setSessionLogs((prev) => [newEntry, ...prev]);
    }

    // Mirror into RBAC/ABAC Real-Time Governance Audit Trail
    recordGovernanceEvent({
      eventType: 'ABAC_CONDITION_CHANGE',
      severity: params.trigger === 'TAMPER_FAILOVER' ? 'CRITICAL' : 'ELEVATED',
      targetPrincipal: `${targetNode.hostname} · ${newEntry.keyLabel}`,
      previousState: `Slot ${targetNode.slotId} · ${prevFp}`,
      newState: `${params.mechanism} · ${nextFp} (${nextStatus})`,
      summary: `Open-Source HSM (Nitrokey NetHSM / CrypTech) PKCS#11 v3.0 key rotation ceremony completed on ${targetNode.nodeId} (${targetNode.location}) via ${params.quorum}.`,
      policyRef: 'FIPS 140-3 L3 · PKCS#11 v3.0 · DORA Art. 9',
    });

    setActionFeedback(
      `Rotated ${newEntry.keyLabel} on ${targetNode.nodeId} (${targetNode.slotId}) — new fingerprint ${nextFp}`
    );

    if (params.openModalAfter) {
      setInspectNodeId(targetNode.nodeId);
      setInspectLogEntry(newEntry);
      setVerificationModalOpen(true);
    }

    setIsRotating(false);
    setShowCeremonyForm(false);
  };

  const handleResyncNtls = (node: ThalesHsm7Node) => {
    setHsmNodes((prev) =>
      prev.map((n) =>
        n.nodeId === node.nodeId
          ? {
              ...n,
              haState: 'ROTATING',
              stateTransitionTick: (n.stateTransitionTick ?? 0) + 1,
            }
          : n
      )
    );

    window.setTimeout(() => {
      setFlashingNodeId(node.nodeId);
      window.setTimeout(() => setFlashingNodeId(null), 1300);

      setHsmNodes((prev) =>
        prev.map((n) =>
          n.nodeId === node.nodeId
            ? {
                ...n,
                haState: 'SYNCED',
                wrapLatencyMs: 1.46,
                tempCelsius: Math.max(36, n.tempCelsius - 3),
                opsPerSec: n.opsPerSec + 1180,
                stateTransitionTick: (n.stateTransitionTick ?? 0) + 1,
              }
            : n
        )
      );
      setActionFeedback(
        `NTLS mutual-TLS channel re-synchronized for ${node.hostname} — HA Group quorum healthy (4/4).`
      );
    }, 420);
  };

  const handleExportCsv = () => {
    if (filteredRotationLogs.length === 0) return;

    const escapeCell = (val: string) => {
      const str = String(val ?? '');
      const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
      return `"${safe.replace(/"/g, '""')}"`;
    };

    const header = [
      'LogID',
      'TimestampUTC',
      'HsmNodeID',
      'HsmHostname',
      'SlotID',
      'KeyLabel',
      'Pkcs11Mechanism',
      'AlgorithmSuite',
      'PreviousFingerprint',
      'NewFingerprint',
      'RotationTrigger',
      'QuorumAttestation',
      'ActorEmail',
      'Status',
    ];

    const rows = filteredRotationLogs.map((r) =>
      [
        r.logId,
        r.occurredAtUtc,
        r.hsmNodeId,
        r.hsmHostname,
        r.slotId,
        r.keyLabel,
        r.pkcs11Mechanism,
        r.algorithmSuite,
        r.previousFingerprint,
        r.newFingerprint,
        r.rotationTrigger,
        r.quorumAttestation,
        r.actorEmail,
        r.status,
      ]
        .map(escapeCell)
        .join(',')
    );

    const csvBody = [header.join(','), ...rows].join('\r\n');
    const stamp = new Date().toISOString().replace(/[:]/g, '').replace('T', '-').slice(0, 17);
    const blob = new Blob([`\uFEFF${csvBody}`], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegiscore-oss-hsm-pkcs11-rotations-${stamp}Z.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    setCsvExportedCount(filteredRotationLogs.length);
  };

  const handleExportVerifiedJson = async (scopeNodeId?: string) => {
    if (isExportingJson) return;
    setIsExportingJson(true);
    try {
      const effectiveScope = scopeNodeId ?? selectedNodeFilter;
      const operatorEmail =
        user?.email ?? activeSubject?.email ?? 'ciso.approver@aegiscore.eu';
      const receipt = await exportVerifiedHsmProvenanceArtifact({
        nodes: hsmNodes,
        rotationLogs: allRotationLogs,
        zeroizationLogs,
        healthHistoryByNode,
        operatorEmail,
        scopeNodeId: effectiveScope,
      });
      setVerifiedArtifactReceipt(receipt);
      setActionFeedback(
        `Exported verified JSON artifact (${receipt.scopeLabel}) · SHA-256 ${receipt.payloadSha256.slice(0, 16)}…`
      );
      recordGovernanceEvent({
        eventType: 'ABAC_CONDITION_CHANGE',
        severity: 'ELEVATED',
        targetPrincipal: `PKCS#11 Export · ${receipt.scopeLabel}`,
        previousState: `${receipt.nodeCount} HSM-7 partitions · ${receipt.certTierCount} ML-DSA-65 cert tiers`,
        newState: `Verified JSON Artifact · sha256:${receipt.payloadSha256.slice(0, 20)}…`,
        summary: `Exported verified cryptographic provenance report and NIST FIPS 204 ML-DSA-65 signing certificate chains (${receipt.filename}).`,
        policyRef: 'FIPS 140-3 L3 · NIST FIPS 204 · DORA Art. 9',
      });
    } finally {
      setIsExportingJson(false);
    }
  };

  const handleCopyReceiptDigest = async () => {
    if (!verifiedArtifactReceipt) return;
    try {
      await navigator.clipboard.writeText(`sha256:${verifiedArtifactReceipt.payloadSha256}`);
      setCopiedReceiptHash(true);
      window.setTimeout(() => setCopiedReceiptHash(false), 1800);
    } catch {
      // Clipboard blocked in sandbox
    }
  };

  return (
    <div className={compact ? 'space-y-4' : 'space-y-5'}>
      {/* Console Header */}
      <div className="bg-slate-900/85 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-cyan-300">
              <span
                className={
                  clusterMetrics.driftCount > 0
                    ? 'rbac-status-pulse rbac-status-pulse-amber'
                    : 'rbac-status-pulse rbac-status-pulse-emerald'
                }
              />
              <span className="uppercase tracking-wider font-semibold">
                Open-Source PKCS#11 v3.0 HSM Console
              </span>
              <span className="text-slate-600">·</span>
              <span className="text-emerald-300">100% Open-Source Auditable HSM</span>
              <span className="text-slate-600">·</span>
              <span className="text-slate-300">CKA_EXTRACTABLE = FALSE</span>
              {canSyncFirestore && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-[10px] text-emerald-300">
                  <Cloud className="w-3 h-3" />
                  WORM Firestore Synced
                </span>
              )}
            </div>
            <h3 className="text-base font-bold text-slate-100">
              Open-Source HSM (Nitrokey NetHSM / CrypTech / SoftHSMv2) HA Cluster &amp; Cryptographic Provenance Console
            </h3>
            <p className="text-xs text-slate-300">
              Zero-lock-in open-source hardware and PKCS#11 v3.0 root-of-trust partitions executing
              ML-KEM-1024, ML-DSA-65, and AES-256-KWP ceremonies with live health fluctuation
              telemetry, SHA-256 verified JSON artifact exports, and full source-auditable firmware.
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-2 pt-2">
              {[
                {
                  name: 'Nitrokey NetHSM v2',
                  license: 'Apache-2.0 / MIT',
                  detail: 'Open-source network HSM firmware · PKCS#11 & mTLS REST API',
                },
                {
                  name: 'CrypTech Open-HSM',
                  license: 'BSD-3-Clause',
                  detail: 'Open hardware FPGA + STM32 + avalanche TRNG root of trust',
                },
                {
                  name: 'SoftHSMv2 (OpenDNSSEC)',
                  license: 'BSD-2-Clause',
                  detail: 'Auditable PKCS#11 v3.0 slot store for Kubernetes & CI/CD',
                },
                {
                  name: 'OpenSSL 3.5 + liboqs',
                  license: 'Apache-2.0 / MIT',
                  detail: 'Native FIPS 203 ML-KEM-1024 & FIPS 204 ML-DSA-65 provider',
                },
              ].map((pillar) => (
                <div
                  key={pillar.name}
                  className="rounded-lg bg-slate-950/90 border border-emerald-500/30 px-2.5 py-2 space-y-0.5"
                >
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="text-[11px] font-bold text-slate-100 truncate">
                      {pillar.name}
                    </span>
                    <span className="px-1.5 py-0.5 rounded bg-emerald-950/90 border border-emerald-500/45 text-[9px] font-mono font-bold text-emerald-300 whitespace-nowrap">
                      {pillar.license}
                    </span>
                  </div>
                  <div className="text-[10px] text-slate-300 leading-snug">{pillar.detail}</div>
                </div>
              ))}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setIsTelemetryLive((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                isTelemetryLive
                  ? 'bg-emerald-500/12 border-emerald-500/45 text-emerald-200 hover:bg-emerald-500/20'
                  : 'bg-slate-800 border-slate-700 text-slate-300 hover:text-white'
              }`}
              title="Toggle real-time health fluctuation telemetry stream on HSM-7 cluster cards"
            >
              {isTelemetryLive ? (
                <Pause className="w-3.5 h-3.5 text-emerald-400" />
              ) : (
                <Play className="w-3.5 h-3.5 text-cyan-400" />
              )}
              <span className="tabular-nums">
                {isTelemetryLive ? `Live Ticker (#${telemetryTickCount})` : 'Telemetry Paused'}
              </span>
            </button>

            <button
              type="button"
              disabled={isExportingJson}
              onClick={() => void handleExportVerifiedJson()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50"
            >
              <FileJson className="w-3.5 h-3.5" />
              <span>
                {isExportingJson
                  ? 'Sealing JSON...'
                  : selectedNodeFilter === 'ALL'
                  ? 'Export Verified JSON'
                  : `Export ${selectedNodeFilter} JSON`}
              </span>
            </button>

            <button
              type="button"
              onClick={() => openVerificationForNode(hsmNodes[0], 'ml_dsa_chain')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/45 text-xs font-mono font-semibold text-emerald-200 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Award className="w-3.5 h-3.5" />
              <span>Verify ML-DSA-65 Chain</span>
            </button>

            <button
              type="button"
              onClick={() => openVerificationForNode(hsmNodes[0], 'zeroization_logs')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-500/12 hover:bg-rose-500/22 border border-rose-500/45 text-xs font-mono font-semibold text-rose-200 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Flame className="w-3.5 h-3.5" />
              <span className="tabular-nums">Zeroization Logs ({zeroizationLogs.length})</span>
            </button>

            <button
              type="button"
              onClick={() => setShowCeremonyForm((prev) => !prev)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-mono font-semibold text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5 text-cyan-400" />
              <span>{showCeremonyForm ? 'Close Ceremony Form' : 'New Key Rotation'}</span>
            </button>

            <button
              type="button"
              onClick={handleExportCsv}
              disabled={filteredRotationLogs.length === 0}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold transition-colors cursor-pointer whitespace-nowrap disabled:opacity-45 disabled:cursor-not-allowed ${
                csvExportedCount !== null
                  ? 'bg-emerald-500/15 border-emerald-500/45 text-emerald-200'
                  : 'bg-slate-800 hover:bg-slate-700 border-slate-700 text-slate-200'
              }`}
            >
              {csvExportedCount !== null ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span className="tabular-nums">Exported {csvExportedCount} CSV</span>
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5 text-cyan-400" />
                  <span className="tabular-nums">
                    Export CSV ({filteredRotationLogs.length})
                  </span>
                </>
              )}
            </button>
          </div>
        </div>

        {/* Upgraded Hardware Cutaway & ML-DSA-65 Lattice Provenance Visual Strip */}
        {!compact && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5 pt-1">
            <div className="relative rounded-xl overflow-hidden border border-slate-800 bg-slate-950 min-h-[148px]">
              <img
                src={hsm7HardwareBlueprintImg}
                alt="Open-Source HSM (Nitrokey NetHSM / CrypTech) FIPS 140-3 Level 3 cutaway showing tamper-evident gold mesh and optical NTLS transceivers"
                referrerPolicy="no-referrer"
                className="w-full h-[156px] object-cover opacity-70"
              />
              <div
                className="absolute inset-0 bg-gradient-to-r from-slate-950/92 via-slate-950/65 to-slate-950/25"
                aria-hidden="true"
              />
              <div className="absolute inset-0 p-4 flex flex-col justify-between">
                <div className="text-[10px] font-mono text-emerald-300 font-semibold">
                  Hardware Cutaway · Open-Source HSM (Nitrokey NetHSM / CrypTech) (FIPS 140-3 L3)
                </div>
                <div className="space-y-1 max-w-md">
                  <div className="text-sm font-bold text-slate-100">
                    Active Gold Tamper Mesh &amp; Dual Optical NTLS Transceivers
                  </div>
                  <div className="text-[11px] text-slate-300 leading-snug">
                    Sub-15ms NIST SP 800-88 zeroization trigger mesh · CKA_EXTRACTABLE=FALSE · 4-Node EU Sovereign Quorum
                  </div>
                </div>
              </div>
            </div>

            <div className="relative rounded-xl overflow-hidden border border-slate-800 bg-slate-950 min-h-[148px]">
              <img
                src={mldsaLatticeVisualImg}
                alt="Four-tier NIST FIPS 204 ML-DSA-65 cryptographic certificate chain and lattice proof vault"
                referrerPolicy="no-referrer"
                className="w-full h-[156px] object-cover opacity-70"
              />
              <div
                className="absolute inset-0 bg-gradient-to-r from-slate-950/92 via-slate-950/65 to-slate-950/25"
                aria-hidden="true"
              />
              <div className="absolute inset-0 p-4 flex flex-col justify-between">
                <div className="text-[10px] font-mono text-cyan-300 font-semibold">
                  Post-Quantum Provenance · NIST FIPS 204 ML-DSA-65 Chain
                </div>
                <div className="space-y-1 max-w-md">
                  <div className="text-sm font-bold text-slate-100">
                    4-Tier Lattice Signing Chain &amp; SHA-256 Verified JSON Artifacts
                  </div>
                  <div className="text-[11px] text-slate-300 leading-snug">
                    ML-DSA-87 Root → SecNumCloud ML-DSA-65 CA → Partition EK → Leaf Signer · Signed Portable Audit Bundles
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Verified JSON Artifact Cryptographic Receipt Banner */}
        {verifiedArtifactReceipt && (
          <div className="rounded-xl bg-cyan-950/35 border border-cyan-500/45 p-3.5 flex flex-col md:flex-row md:items-center justify-between gap-3 audit-detail-enter">
            <div className="space-y-1 min-w-0 font-mono">
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-cyan-200 font-semibold">
                <FileJson className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span>Verified JSON Artifact Sealed &amp; Downloaded</span>
                <span className="text-slate-500">·</span>
                <span className="text-emerald-300">{verifiedArtifactReceipt.scopeLabel}</span>
                <span className="text-slate-500">·</span>
                <span className="text-slate-300 tabular-nums">
                  {verifiedArtifactReceipt.certTierCount} ML-DSA-65 certs ·{' '}
                  {verifiedArtifactReceipt.rotationLogCount} rotations ·{' '}
                  {verifiedArtifactReceipt.zeroizationLogCount} zeroizations
                </span>
              </div>
              <div className="text-[11px] text-emerald-300 break-all tabular-nums">
                Payload SHA-256: sha256:{verifiedArtifactReceipt.payloadSha256}
              </div>
              <div className="text-[10px] text-slate-400 truncate">
                File: {verifiedArtifactReceipt.filename} · Chain Root SHA-256:{' '}
                {verifiedArtifactReceipt.chainRootSha256.slice(0, 24)}…
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => void handleCopyReceiptDigest()}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-cyan-500/45 text-[11px] font-mono text-cyan-200 transition-colors cursor-pointer whitespace-nowrap"
              >
                {copiedReceiptHash ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Copied SHA-256</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Copy Seal Digest</span>
                  </>
                )}
              </button>
            </div>
          </div>
        )}

        {/* Cluster Telemetry Summary Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
          <div className="bg-slate-950/75 border border-slate-800/90 rounded-xl p-3">
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
              HSM-7 HA Quorum
            </div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-bold font-mono text-emerald-300 tabular-nums">
                {clusterMetrics.syncedCount}/{hsmNodes.length}
              </span>
              <span className="text-[11px] font-mono text-slate-400">
                {clusterMetrics.driftCount > 0
                  ? `${clusterMetrics.driftCount} NTLS drift`
                  : 'all partitions synced'}
              </span>
            </div>
          </div>

          <div className="bg-slate-950/75 border border-slate-800/90 rounded-xl p-3">
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
              Aggregate PQC Ops
            </div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-bold font-mono text-cyan-300 tabular-nums">
                {clusterMetrics.totalOps.toLocaleString()}
              </span>
              <span className="text-[11px] font-mono text-slate-400">ops/sec</span>
            </div>
          </div>

          <div className="bg-slate-950/75 border border-slate-800/90 rounded-xl p-3">
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
              Mean Key Wrap Latency
            </div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-bold font-mono text-slate-100 tabular-nums">
                {clusterMetrics.avgLatency} ms
              </span>
              <span className="text-[11px] font-mono text-emerald-400">PKCS#11 C_WrapKey</span>
            </div>
          </div>

          <div className="bg-slate-950/75 border border-slate-800/90 rounded-xl p-3">
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
              Attested Rotations
            </div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-bold font-mono text-amber-300 tabular-nums">
                {allRotationLogs.length}
              </span>
              <span className="text-[11px] font-mono text-slate-400">immutable ceremonies</span>
            </div>
          </div>
        </div>

        {/* Action Feedback Toast */}
        {actionFeedback && (
          <div className="px-3.5 py-2.5 rounded-xl bg-emerald-500/12 border border-emerald-500/40 text-xs font-mono text-emerald-200 flex items-center gap-2 audit-detail-enter">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{actionFeedback}</span>
          </div>
        )}

        {/* Interactive PKCS#11 Key Rotation Ceremony Form */}
        {showCeremonyForm && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void executeKeyRotation({
                nodeId: ceremonyNodeId,
                keyLabel: ceremonyKeyLabel,
                mechanism: ceremonyMechanism,
                trigger: ceremonyTrigger,
                quorum: ceremonyQuorum,
                openModalAfter: true,
              });
            }}
            className="bg-slate-950/85 border border-cyan-500/35 rounded-xl p-4 space-y-3 audit-detail-enter"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono font-bold uppercase tracking-wider text-cyan-300 flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5" />
                Execute PKCS#11 v3.0 Key Rotation Ceremony
              </span>
              <span className="text-[10px] font-mono text-slate-400">
                Non-Extractable Hardware Keygen · CKA_SENSITIVE=TRUE
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              <div>
                <label className="block text-[10px] font-mono uppercase text-slate-400 mb-1">
                  Target Open-Source HSM (NetHSM / CrypTech) Node
                </label>
                <select
                  value={ceremonyNodeId}
                  onChange={(e) => {
                    const nextId = e.target.value;
                    setCeremonyNodeId(nextId);
                    const matched = hsmNodes.find((n) => n.nodeId === nextId);
                    if (matched) setCeremonyKeyLabel(matched.activeKeyLabel);
                  }}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  {hsmNodes.map((node) => (
                    <option key={node.nodeId} value={node.nodeId}>
                      {node.nodeId} ({node.slotId}) — {node.location.split(' · ')[0]}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-[10px] font-mono uppercase text-slate-400 mb-1">
                  PKCS#11 Mechanism
                </label>
                <select
                  value={ceremonyMechanism}
                  onChange={(e) => setCeremonyMechanism(e.target.value as Pkcs11Mechanism)}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  {(Object.keys(MECHANISM_TO_SUITE) as Pkcs11Mechanism[]).map((mech) => (
                    <option key={mech} value={mech}>
                      {mech}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-[10px] font-mono uppercase text-slate-400 mb-1">
                  Key Handle / Label
                </label>
                <input
                  type="text"
                  value={ceremonyKeyLabel}
                  onChange={(e) => setCeremonyKeyLabel(e.target.value)}
                  required
                  minLength={3}
                  maxLength={96}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div>
                <label className="block text-[10px] font-mono uppercase text-slate-400 mb-1">
                  Rotation Trigger
                </label>
                <select
                  value={ceremonyTrigger}
                  onChange={(e) => setCeremonyTrigger(e.target.value as HsmRotationTrigger)}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  <option value="PED_QUORUM_CEREMONY">PED Quorum Ceremony (Dual Custody)</option>
                  <option value="SCHEDULED_90D">Scheduled 90-Day DORA Rotation</option>
                  <option value="MANUAL_OPERATOR">Manual Operator Re-Key</option>
                  <option value="TAMPER_FAILOVER">Tamper / Zeroization Failover</option>
                </select>
              </div>

              <div className="md:col-span-2">
                <label className="block text-[10px] font-mono uppercase text-slate-400 mb-1">
                  Quorum Attestation Reference
                </label>
                <input
                  type="text"
                  value={ceremonyQuorum}
                  onChange={(e) => setCeremonyQuorum(e.target.value)}
                  required
                  minLength={3}
                  maxLength={96}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setShowCeremonyForm(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-900 text-xs font-mono text-slate-300 hover:text-white cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={isRotating}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/50 text-xs font-mono font-bold text-emerald-200 transition-colors cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isRotating ? 'animate-spin' : ''}`} />
                <span>Execute Rotation &amp; Open Verification Modal</span>
              </button>
            </div>
          </form>
        )}
      </div>

      {/* 4 Open-Source HSM (Nitrokey NetHSM / CrypTech) HA Cluster Status Cards with Smooth Pulse Transitions & Live Health Fluctuation Telemetry Ticker */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {hsmNodes.map((node) => {
          const isDrift = node.haState === 'NTLS_DRIFT';
          const isNodeRotating = node.haState === 'ROTATING';
          const isZeroizing = node.haState === 'ZEROIZING';
          const isFlashing = flashingNodeId === node.nodeId;
          const isFilteredNode = selectedNodeFilter === node.nodeId;
          const samples = healthHistoryByNode[node.nodeId] ?? [];
          const latestSample = samples[samples.length - 1];
          const prevSample = samples.length > 1 ? samples[samples.length - 2] : undefined;
          const preciseHealth = latestSample?.healthScore ?? computePreciseNodeHealth(node);
          const healthScore = Math.round(preciseHealth);
          const healthDelta = latestSample?.healthDelta ?? 0;
          const latencyJitter =
            latestSample && prevSample
              ? Number((latestSample.wrapLatencyMs - prevSample.wrapLatencyMs).toFixed(2))
              : 0;
          const opsDelta =
            latestSample && prevSample ? latestSample.opsPerSec - prevSample.opsPerSec : 0;
          const pulseWaveTick = pulseWaveTickByNode[node.nodeId] ?? 0;

          const ringTone = isZeroizing
            ? 'hsm-health-ring-rose'
            : isNodeRotating
            ? 'hsm-health-ring-cyan'
            : isDrift
            ? 'hsm-health-ring-amber'
            : 'hsm-health-ring-emerald';
          const pulseWaveClass = isZeroizing
            ? 'hsm-card-pulse-transition-rose'
            : isNodeRotating
            ? 'hsm-card-pulse-transition-cyan'
            : isDrift
            ? 'hsm-card-pulse-transition-amber'
            : 'hsm-card-pulse-transition-emerald';
          const ringStroke = isZeroizing
            ? '#f43f5e'
            : isNodeRotating
            ? '#22d3ee'
            : isDrift
            ? '#f59e0b'
            : '#10b981';
          const circumference = 2 * Math.PI * 18;
          const dashOffset = circumference * (1 - preciseHealth / 100);

          // Build SVG sparkline coordinates for live health fluctuation telemetry ticker
          const sparkW = 144;
          const sparkH = 26;
          const minScore = isDrift ? 76 : 92;
          const maxScore = isDrift ? 88 : 100;
          const sparkPoints = samples.map((s, i) => {
            const x = samples.length > 1 ? (i / (samples.length - 1)) * (sparkW - 6) + 3 : sparkW / 2;
            const norm = Math.max(0, Math.min(1, (s.healthScore - minScore) / (maxScore - minScore)));
            const y = sparkH - 4 - norm * (sparkH - 8);
            return { x, y };
          });
          const polylineStr = sparkPoints.map((pt) => `${pt.x.toFixed(1)},${pt.y.toFixed(1)}`).join(' ');
          const lastPt = sparkPoints[sparkPoints.length - 1] ?? { x: sparkW - 3, y: sparkH / 2 };
          const areaPathStr =
            sparkPoints.length > 1
              ? `M ${sparkPoints[0].x.toFixed(1)},${sparkH - 2} L ${sparkPoints
                  .map((pt) => `${pt.x.toFixed(1)},${pt.y.toFixed(1)}`)
                  .join(' L ')} L ${lastPt.x.toFixed(1)},${sparkH - 2} Z`
              : '';

          return (
            <div
              key={node.nodeId}
              className={`hsm-cluster-card bg-slate-900/85 border rounded-2xl p-4 space-y-3.5 ${
                isZeroizing
                  ? 'hsm-cluster-card-zeroizing border-rose-500/75 bg-rose-950/15'
                  : isNodeRotating
                  ? 'hsm-cluster-card-rotating border-cyan-500/75 bg-cyan-950/15'
                  : isFlashing
                  ? 'hsm-card-rotation-flash hsm-cluster-card-synced-transition border-emerald-500/75'
                  : isFilteredNode
                  ? 'border-cyan-500/60 bg-cyan-950/10'
                  : isDrift
                  ? 'border-amber-500/50'
                  : 'border-slate-800 hover:border-slate-700'
              }`}
            >
              {/* Smooth Pulse Wave Overlay Layer triggered on real-time health fluctuations */}
              {pulseWaveTick > 0 && (
                <div
                  key={`${node.nodeId}-pulse-${pulseWaveTick}`}
                  aria-hidden="true"
                  className={`pointer-events-none absolute inset-0 rounded-2xl ${pulseWaveClass}`}
                />
              )}

              {/* Card Top Row with Concentric & Orbiting Pulsing Health Ring Medallion */}
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start gap-3 min-w-0">
                  {/* Pulsing Health Ring Medallion */}
                  <div
                    className={`relative w-12 h-12 shrink-0 flex items-center justify-center rounded-full ${ringTone}`}
                    title={`HA Partition Health Score: ${preciseHealth.toFixed(1)}% (${node.haState})`}
                  >
                    <span className="hsm-health-ring-outer" />
                    <span className="hsm-health-ring-inner" />
                    <span className="hsm-health-ring-orbit" />
                    <svg
                      viewBox="0 0 44 44"
                      className="w-12 h-12 -rotate-90"
                      data-theme-aware="true"
                      aria-hidden="true"
                    >
                      <circle
                        cx="22"
                        cy="22"
                        r="18"
                        fill="none"
                        stroke="rgba(51,65,85,0.65)"
                        strokeWidth="3"
                      />
                      <circle
                        cx="22"
                        cy="22"
                        r="18"
                        fill="none"
                        stroke={ringStroke}
                        strokeWidth="3"
                        strokeLinecap="round"
                        strokeDasharray={circumference}
                        strokeDashoffset={dashOffset}
                        style={{
                          transition:
                            'stroke-dashoffset 520ms cubic-bezier(0.16, 1, 0.3, 1), stroke 320ms ease',
                        }}
                      />
                    </svg>
                    <span
                      key={`${node.nodeId}-score-${node.stateTransitionTick ?? 0}-${healthScore}`}
                      className={`absolute text-[10px] font-mono font-bold tabular-nums hsm-telemetry-swap ${
                        isZeroizing
                          ? 'text-rose-300'
                          : isNodeRotating
                          ? 'text-cyan-300'
                          : isDrift
                          ? 'text-amber-300'
                          : 'text-emerald-300'
                      }`}
                    >
                      {isZeroizing ? 'WIPE' : isNodeRotating ? 'KEY' : `${healthScore}%`}
                    </span>
                  </div>

                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
                      <span className="font-bold text-cyan-300">{node.nodeId}</span>
                      <span className="text-slate-600">·</span>
                      <span className="text-slate-400">Slot {node.slotId}</span>
                      <span className="text-slate-600">·</span>
                      <span className="text-emerald-300">{node.fipsLevel}</span>
                    </div>
                    <h4 className="text-sm font-bold text-slate-100 truncate">{node.hostname}</h4>
                    <p className="text-[11px] text-slate-400 truncate">
                      {node.location} · {node.role}
                    </p>
                  </div>
                </div>

                <span
                  key={`${node.nodeId}-state-${node.haState}-${node.stateTransitionTick ?? 0}`}
                  className={`shrink-0 px-2 py-0.5 rounded border text-[10px] font-mono font-bold hsm-telemetry-swap ${
                    isZeroizing
                      ? 'bg-rose-500/20 border-rose-400/70 text-rose-200'
                      : isNodeRotating
                      ? 'bg-cyan-500/20 border-cyan-400/65 text-cyan-200'
                      : isDrift
                      ? 'bg-amber-500/15 border-amber-500/50 text-amber-200'
                      : 'bg-emerald-500/15 border-emerald-500/45 text-emerald-200'
                  }`}
                >
                  {isZeroizing
                    ? 'ZEROIZING...'
                    : isNodeRotating
                    ? 'ROTATING...'
                    : isDrift
                    ? 'NTLS DRIFT'
                    : 'HA SYNCED'}
                </span>
              </div>

              {/* Real-Time Health Fluctuation Telemetry Ticker with Live Sparkline */}
              <div className="hsm-health-ticker-bar rounded-xl bg-slate-950/90 border border-slate-800/90 px-3 py-2 space-y-1.5">
                {isTelemetryLive && (
                  <span
                    aria-hidden="true"
                    className={`hsm-ticker-pulse-beam ${
                      isZeroizing
                        ? 'hsm-ticker-pulse-beam-rose'
                        : isDrift
                        ? 'hsm-ticker-pulse-beam-amber'
                        : ''
                    }`}
                  />
                )}
                <div className="relative flex items-center justify-between gap-2 text-[10px] font-mono">
                  <span className="inline-flex items-center gap-1.5 text-slate-400">
                    <Activity
                      className={`w-3 h-3 ${
                        isZeroizing
                          ? 'text-rose-400'
                          : isDrift
                          ? 'text-amber-400'
                          : 'text-cyan-400'
                      }`}
                    />
                    <span>Health Fluctuation Ticker</span>
                  </span>
                  <div className="flex items-center gap-2 tabular-nums">
                    <span
                      key={`${node.nodeId}-hval-${latestSample?.seq ?? 0}`}
                      className={`font-bold ${
                        healthDelta >= 0 ? 'hsm-delta-tick-up' : 'hsm-delta-tick-down'
                      } ${
                        isZeroizing
                          ? 'text-rose-300'
                          : isDrift
                          ? 'text-amber-300'
                          : 'text-emerald-300'
                      }`}
                    >
                      {preciseHealth.toFixed(1)}%
                    </span>
                    <span
                      key={`${node.nodeId}-hdelta-${latestSample?.seq ?? 0}`}
                      className={`inline-flex items-center gap-0.5 font-semibold ${
                        healthDelta > 0
                          ? 'text-emerald-400 hsm-delta-tick-up'
                          : healthDelta < 0
                          ? 'text-amber-400 hsm-delta-tick-down'
                          : 'text-slate-400'
                      }`}
                    >
                      {healthDelta > 0 ? (
                        <TrendingUp className="w-2.5 h-2.5" />
                      ) : healthDelta < 0 ? (
                        <TrendingDown className="w-2.5 h-2.5" />
                      ) : null}
                      <span>
                        {healthDelta > 0
                          ? `+${healthDelta.toFixed(1)}%`
                          : healthDelta < 0
                          ? `${healthDelta.toFixed(1)}%`
                          : '±0.0%'}
                      </span>
                    </span>
                  </div>
                </div>

                <div className="relative flex items-center justify-between gap-3">
                  <svg
                    viewBox={`0 0 ${sparkW} ${sparkH}`}
                    className="w-[144px] h-[26px] shrink-0 overflow-visible"
                    data-theme-aware="true"
                    aria-label={`Live health fluctuation sparkline for ${node.nodeId}`}
                  >
                    <defs>
                      <linearGradient id={`hsm-spark-${node.nodeId}`} x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor={ringStroke} stopOpacity="0.34" />
                        <stop offset="100%" stopColor={ringStroke} stopOpacity="0.02" />
                      </linearGradient>
                    </defs>
                    {areaPathStr && (
                      <path d={areaPathStr} fill={`url(#hsm-spark-${node.nodeId})`} />
                    )}
                    {polylineStr && (
                      <polyline
                        fill="none"
                        stroke={ringStroke}
                        strokeWidth="1.6"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        points={polylineStr}
                      />
                    )}
                    <circle
                      cx={lastPt.x}
                      cy={lastPt.y}
                      r="3.2"
                      fill={ringStroke}
                      className="hsm-sparkline-dot-pulse"
                    />
                    <circle cx={lastPt.x} cy={lastPt.y} r="1.8" fill="#f8fafc" />
                  </svg>

                  <div className="flex flex-wrap items-center justify-end gap-x-2.5 gap-y-0.5 text-[10px] font-mono text-slate-400 tabular-nums">
                    <span>
                      Lat{' '}
                      <strong className={latencyJitter > 0 ? 'text-amber-300' : 'text-emerald-300'}>
                        {latencyJitter >= 0 ? `+${latencyJitter.toFixed(2)}` : latencyJitter.toFixed(2)}ms
                      </strong>
                    </span>
                    <span className="text-slate-700">·</span>
                    <span>
                      Ops{' '}
                      <strong className={opsDelta >= 0 ? 'text-cyan-300' : 'text-slate-300'}>
                        {opsDelta >= 0 ? `+${opsDelta}` : opsDelta}/s
                      </strong>
                    </span>
                    <span className="text-slate-700">·</span>
                    <span className="text-slate-500">
                      {latestSample ? `${latestSample.timestampUtc.slice(11, 19)}Z` : 'live'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Hardware Telemetry Bar */}
              <div
                key={`${node.nodeId}-telemetry-${node.stateTransitionTick ?? 0}`}
                className="grid grid-cols-4 gap-2 text-[11px] font-mono bg-slate-950/80 border border-slate-800/90 rounded-xl p-2.5 hsm-telemetry-swap"
              >
                <div>
                  <div className="text-[9px] uppercase text-slate-500 flex items-center gap-1">
                    <Thermometer className="w-2.5 h-2.5" />
                    Temp
                  </div>
                  <div
                    className={`mt-0.5 font-bold tabular-nums ${
                      node.tempCelsius >= 41 ? 'text-amber-300' : 'text-slate-200'
                    }`}
                  >
                    {node.tempCelsius}°C
                  </div>
                </div>
                <div>
                  <div className="text-[9px] uppercase text-slate-500">Battery</div>
                  <div className="mt-0.5 font-bold text-slate-200 tabular-nums">
                    {node.batteryVolts.toFixed(2)}V
                  </div>
                </div>
                <div>
                  <div className="text-[9px] uppercase text-slate-500">Wrap Lat</div>
                  <div
                    className={`mt-0.5 font-bold tabular-nums ${
                      node.wrapLatencyMs > 1.8 ? 'text-amber-300' : 'text-emerald-300'
                    }`}
                  >
                    {node.wrapLatencyMs.toFixed(2)}ms
                  </div>
                </div>
                <div>
                  <div className="text-[9px] uppercase text-slate-500">Throughput</div>
                  <div className="mt-0.5 font-bold text-cyan-300 tabular-nums">
                    {node.opsPerSec.toLocaleString()}/s
                  </div>
                </div>
              </div>

              {/* Active Partition, ML-DSA-65 Chain & Zeroization Mesh Seal */}
              <div className="rounded-xl bg-slate-950/65 border border-slate-800/80 p-2.5 space-y-1.5 font-mono text-[11px]">
                <div className="flex items-center justify-between text-[10px] text-slate-400">
                  <span className="inline-flex items-center gap-1">
                    <Cpu className="w-3 h-3 text-cyan-400" />
                    {node.partitionLabel}
                  </span>
                  <span>
                    {node.pedQuorum} · FW {node.firmware}
                  </span>
                </div>
                <div
                  key={`${node.nodeId}-key-${node.rotationCount}`}
                  className="flex items-center justify-between gap-2 pt-0.5 hsm-telemetry-swap"
                >
                  <span className="text-slate-100 font-semibold truncate">
                    {node.activeKeyLabel}
                  </span>
                  <span className="text-[10px] text-emerald-300 shrink-0 tabular-nums">
                    v{node.rotationCount}
                  </span>
                </div>
                <div className="flex items-center justify-between text-[10px] text-slate-500">
                  <span className="truncate">{node.activeFingerprint}</span>
                  <span className="shrink-0 tabular-nums">
                    {node.lastRotatedUtc.replace('T', ' ').slice(0, 19)}Z
                  </span>
                </div>
                <div className="pt-1 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[10px]">
                  <span className="inline-flex items-center gap-1 text-emerald-300">
                    <Award className="w-3 h-3 shrink-0" />
                    ML-DSA-65 Chain: {node.mlDsa65CertSerial}
                  </span>
                  <span className="inline-flex items-center gap-1 text-rose-300 tabular-nums">
                    <Flame className="w-3 h-3 shrink-0" />
                    Zeroize Mesh Armed · {node.zeroizationEventCount} drills
                  </span>
                </div>
              </div>

              {/* Card Action Bar */}
              <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => openVerificationForNode(node, 'provenance')}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-cyan-500/12 hover:bg-cyan-500/22 border border-cyan-500/40 text-[11px] font-mono font-semibold text-cyan-200 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <Eye className="w-3 h-3" />
                    <span>Proof</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => openVerificationForNode(node, 'ml_dsa_chain')}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/40 text-[11px] font-mono font-semibold text-emerald-200 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <Award className="w-3 h-3" />
                    <span>ML-DSA-65</span>
                  </button>

                  <button
                    type="button"
                    disabled={isExportingJson}
                    onClick={() => void handleExportVerifiedJson(node.nodeId)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-cyan-500/35 text-[11px] font-mono font-semibold text-cyan-200 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50"
                    title={`Download verified JSON provenance report & ML-DSA-65 chain for ${node.nodeId}`}
                  >
                    <FileJson className="w-3 h-3 text-cyan-400" />
                    <span>JSON</span>
                  </button>

                  <button
                    type="button"
                    disabled={isRotating}
                    onClick={() => void runZeroizationDrill(node)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/40 text-[11px] font-mono font-semibold text-rose-200 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50"
                  >
                    <Flame className="w-3 h-3" />
                    <span>Zeroize</span>
                  </button>

                  <button
                    type="button"
                    onClick={() =>
                      setSelectedNodeFilter((prev) =>
                        prev === node.nodeId ? 'ALL' : node.nodeId
                      )
                    }
                    className={`px-2 py-1 rounded-lg border text-[11px] font-mono transition-colors cursor-pointer whitespace-nowrap ${
                      isFilteredNode
                        ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {isFilteredNode ? 'Filtered' : 'Logs'}
                  </button>
                </div>

                <div className="flex items-center gap-1.5">
                  {isDrift && (
                    <button
                      type="button"
                      onClick={() => handleResyncNtls(node)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/45 text-[11px] font-mono font-semibold text-amber-200 transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <Zap className="w-3 h-3" />
                      <span>Re-Sync</span>
                    </button>
                  )}

                  <button
                    type="button"
                    disabled={isRotating}
                    onClick={() => {
                      void executeKeyRotation({
                        nodeId: node.nodeId,
                        keyLabel: node.activeKeyLabel,
                        mechanism: getDefaultMechanismForKey(node.activeKeyLabel),
                        trigger: 'PED_QUORUM_CEREMONY',
                        quorum: `${node.pedQuorum} · Slot ${node.slotId} Operator Ceremony`,
                      });
                    }}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/45 text-[11px] font-mono font-semibold text-emerald-200 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50"
                  >
                    <RefreshCw className={`w-3 h-3 ${isNodeRotating ? 'animate-spin' : ''}`} />
                    <span>Rotate Key</span>
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* ArchiMate 3.2, Live Vector SVG & GIF-Powered Architecture Blueprints */}
      <HsmArchitectureDiagramsPanel
        hsmNodes={hsmNodes}
        onInspectNode={openVerificationForNode}
      />

      {/* Cryptographic Key Rotation Audit Logs Table */}
      <div className="bg-slate-900/85 border border-slate-800 rounded-2xl overflow-hidden">
        <div className="px-4 py-3.5 border-b border-slate-800 bg-slate-950/60 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rbac-status-pulse rbac-status-pulse-cyan" />
            <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-200">
              Cryptographic Key Rotation Audit Logs ({filteredRotationLogs.length})
            </h4>
            <span className="inline-flex items-center gap-1 text-[10px] font-mono text-emerald-400">
              <Lock className="w-3 h-3" />
              Immutable PKCS#11 Trail
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={selectedNodeFilter}
              onChange={(e) => setSelectedNodeFilter(e.target.value)}
              aria-label="Filter key rotation logs by Open-Source HSM (NetHSM / CrypTech) node"
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All HSM-7 Nodes</option>
              {hsmNodes.map((n) => (
                <option key={n.nodeId} value={n.nodeId}>
                  {n.nodeId} ({n.slotId})
                </option>
              ))}
            </select>

            <select
              value={mechanismFilter}
              onChange={(e) => setMechanismFilter(e.target.value as 'ALL' | Pkcs11Mechanism)}
              aria-label="Filter key rotation logs by PKCS#11 mechanism"
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All PKCS#11 Mechanisms</option>
              {(Object.keys(MECHANISM_TO_SUITE) as Pkcs11Mechanism[]).map((mech) => (
                <option key={mech} value={mech}>
                  {mech}
                </option>
              ))}
            </select>

            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search key, fingerprint, actor..."
                className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 w-56"
              />
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/80 text-[10px] font-mono uppercase tracking-wider text-slate-400 border-b border-slate-800">
              <tr>
                <th className="px-4 py-3">Timestamp / ID</th>
                <th className="px-4 py-3">HSM-7 Partition</th>
                <th className="px-4 py-3">Key Handle &amp; PKCS#11 Mechanism</th>
                <th className="px-4 py-3">Cryptographic Fingerprint Transition</th>
                <th className="px-4 py-3">Quorum &amp; Verification</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredRotationLogs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-xs font-mono text-slate-400">
                    No cryptographic key rotation ceremonies match the active filters.
                  </td>
                </tr>
              ) : (
                filteredRotationLogs.map((log, idx) => (
                  <tr
                    key={`${log.logId}-f${logFilterTick}`}
                    style={{ animationDelay: `${Math.min(idx, 10) * 40}ms` }}
                    className="audit-event-row hover:bg-slate-800/30 audit-chrono-row-transition"
                  >
                    <td className="px-4 py-3 font-mono text-[11px] whitespace-nowrap tabular-nums">
                      <div className="text-slate-200">
                        {log.occurredAtUtc.replace('T', ' ').slice(0, 19)}Z
                      </div>
                      <div className="text-[10px] text-slate-500 flex items-center gap-1 mt-0.5">
                        <span>{log.logId}</span>
                        {log.persistedInFirestore && (
                          <span title="Immutable Firestore Record" className="inline-flex">
                            <Cloud className="w-3 h-3 text-emerald-400" />
                          </span>
                        )}
                      </div>
                    </td>

                    <td className="px-4 py-3 font-mono text-[11px] whitespace-nowrap">
                      <div className="text-cyan-300 font-semibold">
                        {log.hsmNodeId} · {log.slotId}
                      </div>
                      <div className="text-[10px] text-slate-500">{log.hsmHostname}</div>
                    </td>

                    <td className="px-4 py-3 font-mono text-[11px]">
                      <div className="text-slate-100 font-semibold">{log.keyLabel}</div>
                      <div className="text-[10px] text-cyan-300/90 mt-0.5">
                        {log.pkcs11Mechanism}
                      </div>
                      <div className="text-[10px] text-slate-500">{log.algorithmSuite}</div>
                    </td>

                    <td className="px-4 py-3 font-mono text-[10px]">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-slate-400">{log.previousFingerprint}</span>
                        <ArrowRight className="w-3 h-3 text-cyan-400 shrink-0" />
                        <span className="text-emerald-300 font-semibold">
                          {log.newFingerprint}
                        </span>
                      </div>
                      <div className="text-slate-500 mt-0.5">
                        Trigger: {log.rotationTrigger} · Actor: {log.actorEmail}
                      </div>
                    </td>

                    <td className="px-4 py-3 font-mono text-[10px]">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border font-bold ${
                            log.status === 'DUAL_CUSTODY_VERIFIED'
                              ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200'
                              : log.status === 'HA_SYNC_PENDING'
                              ? 'bg-amber-500/15 border-amber-500/45 text-amber-200'
                              : 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
                          }`}
                        >
                          <ShieldCheck className="w-3 h-3" />
                          {log.status}
                        </span>
                        <button
                          type="button"
                          onClick={() => openVerificationForLog(log)}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-cyan-500/12 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 font-semibold cursor-pointer"
                        >
                          <Eye className="w-3 h-3" />
                          <span>Inspect Proof</span>
                        </button>
                      </div>
                      <div className="text-slate-400 mt-1">{log.quorumAttestation}</div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Dedicated Open-Source HSM (NetHSM / CrypTech) Cryptographic Proof Inspector Modal (Provenance, ML-DSA-65 Chain & Zeroization Logs) */}
      <HsmKeyRotationVerificationModal
        isOpen={verificationModalOpen}
        onClose={() => setVerificationModalOpen(false)}
        node={inspectedNode}
        logEntry={inspectLogEntry}
        allNodes={hsmNodes}
        zeroizationLogs={zeroizationLogs}
        initialTab={verificationModalTab}
        onTriggerVerifiedRotation={(targetNode) => {
          void executeKeyRotation({
            nodeId: targetNode.nodeId,
            keyLabel: targetNode.activeKeyLabel,
            mechanism: getDefaultMechanismForKey(targetNode.activeKeyLabel),
            trigger: 'PED_QUORUM_CEREMONY',
            quorum: `${targetNode.pedQuorum} · Verified Modal Re-Key Ceremony`,
            openModalAfter: true,
          });
        }}
        onRunZeroizationDrill={(targetNode) => {
          void runZeroizationDrill(targetNode);
        }}
      />
    </div>
  );
};
