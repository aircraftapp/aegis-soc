import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  Download,
  FileJson,
  FileSpreadsheet,
  KeyRound,
  Lock,
  Pause,
  Play,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Thermometer,
  Zap,
} from 'lucide-react';
import {
  buildEncryptedHsmBackupPackage,
  buildVendorRotationCli,
  CADENCE_SECONDS,
  computeAuditEntryDigest,
  EncryptedHsmBackupPackage,
  formatAuditLogsCsv,
  generatePartitionKeyFingerprint,
  HSM_AUDIT_GENESIS_HASH,
  HSM_AUDIT_GENESIS_SHA512,
  HsmAuditChainVerificationReport,
  HsmAuditEventType,
  HsmBackupWrapProfile,
  HsmCipherMechanism,
  HsmClusterPartitionNode,
  HsmHashAlgorithm,
  HsmPartitionAuditEntry,
  HsmRotationCadence,
  HsmVendor,
  INITIAL_HSM_AUDIT_LOGS,
  INITIAL_HYBRID_HSM_CLUSTER,
  MECHANISM_LABELS,
  sealHsmAuditEntries,
  verifyHsmAuditChain,
} from '../utils/hsmClusterCrypto';
import { HsmBackupVaultViewer } from './HsmBackupVaultViewer';
import { LunaHsmRecoveryTestSuitePanel } from './LunaHsmRecoveryTestSuitePanel';
import {
  LunaHsmRemoteMtlsRotationPanel,
  LunaRemoteRotationReceiptDto,
} from './LunaHsmRemoteMtlsRotationPanel';
import { LunaHsmHardwarePerfMonitor } from './LunaHsmHardwarePerfMonitor';
import { HsmSlotAndMtlsConfigWizard } from './HsmSlotAndMtlsConfigWizard';
import { MultiTenantHsmAndOssSecurityHub } from './MultiTenantHsmAndOssSecurityHub';

interface HsmClusterCommandPanelProps {
  compact?: boolean;
}

const STAGE_PROGRESS: Record<HsmClusterPartitionNode['rotationStage'], { label: string; pct: number }> = {
  IDLE: { label: 'Nominal', pct: 100 },
  KEYGEN: { label: '1/4 Generating Keypair', pct: 28 },
  QUORUM_ATTEST: { label: '2/4 Quorum Attestation', pct: 56 },
  HA_REPLICATE: { label: '3/4 Replicating HA Slot', pct: 80 },
  ZEROIZE_OLD: { label: '4/4 Zeroizing Retired Key', pct: 95 },
};

function formatTtl(seconds: number): string {
  if (seconds <= 0) return 'DUE NOW';
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) {
    const m = Math.floor(seconds / 60);
    const s = seconds % 60;
    return `${m}m ${String(s).padStart(2, '0')}s`;
  }
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return `${h}h ${String(m).padStart(2, '0')}m`;
}

function downloadTextFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export const HsmClusterCommandPanel: React.FC<HsmClusterCommandPanelProps> = ({
  compact = false,
}) => {
  const [nodes, setNodes] = useState<HsmClusterPartitionNode[]>(INITIAL_HYBRID_HSM_CLUSTER);
  const [auditLogs, setAuditLogs] = useState<HsmPartitionAuditEntry[]>(INITIAL_HSM_AUDIT_LOGS);
  const [vendorFilter, setVendorFilter] = useState<'ALL' | HsmVendor>('ALL');

  // Automated Cryptographic Partition Key Rotation Engine state
  const [autoRotateArmed, setAutoRotateArmed] = useState<boolean>(true);
  const [rotationCadence, setRotationCadence] = useState<HsmRotationCadence>('15s_live');
  const [targetMechanism, setTargetMechanism] = useState<HsmCipherMechanism>('CKM_ML_KEM_KEY_PAIR_GEN');
  const [zeroizeRetiredOnRotate, setZeroizeRetiredOnRotate] = useState<boolean>(true);

  // Secure Encrypted Backup Export state
  const [backupScope, setBackupScope] = useState<string>('ALL');
  const [backupWrapProfile, setBackupWrapProfile] = useState<HsmBackupWrapProfile>('AES_256_GCM_SHAMIR_3OF5');
  const [backupCustodianTag, setBackupCustodianTag] = useState<string>('CISO-SOVEREIGN-ESCROW-EU');
  const [backupPassphrase, setBackupPassphrase] = useState<string>('AegisCore-Quorum-3of5-2026!');
  const [isExportingBackup, setIsExportingBackup] = useState<boolean>(false);
  const [lastBackupReceipt, setLastBackupReceipt] = useState<EncryptedHsmBackupPackage | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Audit Log search/filter & automated SHA-256 / SHA-512 integrity verification state
  const [auditSearch, setAuditSearch] = useState<string>('');
  const [auditEventFilter, setAuditEventFilter] = useState<'ALL' | HsmAuditEventType>('ALL');
  const [auditVendorFilter, setAuditVendorFilter] = useState<'ALL' | HsmVendor>('ALL');
  const [hashAlgorithm, setHashAlgorithm] = useState<HsmHashAlgorithm>('SHA-256');
  const [expandedAuditId, setExpandedAuditId] = useState<string | null>(INITIAL_HSM_AUDIT_LOGS[0].auditId);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [auditChainReport, setAuditChainReport] = useState<HsmAuditChainVerificationReport | null>(null);
  const [isVerifyingChain, setIsVerifyingChain] = useState<boolean>(false);
  const [isServerVerifying, setIsServerVerifying] = useState<boolean>(false);
  const [backendLedgerSynced, setBackendLedgerSynced] = useState<boolean>(false);
  const [tamperTestActive, setTamperTestActive] = useState<boolean>(false);

  const rotatingIdsRef = useRef<Set<string>>(new Set());
  const nodesRef = useRef<HsmClusterPartitionNode[]>(nodes);
  nodesRef.current = nodes;
  const auditLogsRef = useRef<HsmPartitionAuditEntry[]>(auditLogs);
  auditLogsRef.current = auditLogs;
  const cleanLedgerSnapshotRef = useRef<HsmPartitionAuditEntry[] | null>(null);

  const notify = useCallback((msg: string) => {
    setStatusBanner(msg);
  }, []);

  // Hydrate dual SHA-256 / SHA-512 sealed HSM audit ledger from backend API (with local Web Crypto fallback)
  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const res = await fetch('/api/hsm/audit-logs?algorithm=SHA-256');
        const data = await res.json();
        if (active && data?.ok && Array.isArray(data.entries) && data.entries.length > 0) {
          setAuditLogs(data.entries);
          auditLogsRef.current = data.entries;
          setBackendLedgerSynced(true);
          if (data.activeVerification) {
            setAuditChainReport(data.activeVerification as HsmAuditChainVerificationReport);
          }
          return;
        }
      } catch {
        // Fallback to local Web Crypto sealing below
      }
      const sealed = await sealHsmAuditEntries(INITIAL_HSM_AUDIT_LOGS);
      if (!active) return;
      setAuditLogs(sealed);
      auditLogsRef.current = sealed;
    })();
    return () => {
      active = false;
    };
  }, []);

  // Automatically re-verify the complete SHA-256 or SHA-512 hash chain whenever ledger or algorithm updates
  useEffect(() => {
    let active = true;
    setIsVerifyingChain(true);
    void (async () => {
      const report = await verifyHsmAuditChain(auditLogs, hashAlgorithm);
      if (!active) return;
      setAuditChainReport(report);
      setIsVerifyingChain(false);
    })();
    return () => {
      active = false;
    };
  }, [auditLogs, hashAlgorithm]);

  const handleManualVerifyAuditChain = useCallback(async () => {
    setIsVerifyingChain(true);
    const report = await verifyHsmAuditChain(auditLogsRef.current, hashAlgorithm);
    setAuditChainReport(report);
    setIsVerifyingChain(false);
    notify(
      report.chainIntact
        ? `${hashAlgorithm} audit ledger verified locally via Web Crypto: ${report.verifiedCount}/${report.totalEntries} rotation entries intact (${report.latencyMs}ms).`
        : `${hashAlgorithm} integrity alert: ${report.tamperedCount} of ${report.totalEntries} audit entries failed hash-chain verification.`
    );
  }, [hashAlgorithm, notify]);

  const handleServerVerifyAuditChain = useCallback(async () => {
    setIsServerVerifying(true);
    try {
      const res = await fetch('/api/hsm/audit-logs/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          algorithm: hashAlgorithm,
          entries: auditLogsRef.current,
        }),
      });
      const data = await res.json();
      const serverReport = (data.report || data.verification) as
        | HsmAuditChainVerificationReport
        | undefined;
      if (res.ok && data?.ok && serverReport) {
        setAuditChainReport(serverReport);
        setBackendLedgerSynced(true);
        notify(
          serverReport.chainIntact
            ? `Server Node.js ${hashAlgorithm} attestation passed: ${serverReport.verifiedCount}/${serverReport.totalEntries} custody entries verified (${serverReport.latencyMs}ms).`
            : `Server Node.js ${hashAlgorithm} attestation detected tampering on ${serverReport.tamperedCount}/${serverReport.totalEntries} entries.`
        );
      } else {
        notify(data?.error || 'Server audit verification returned an error.');
      }
    } catch {
      notify('Unable to reach backend HSM verification service; local Web Crypto verifier remains active.');
    } finally {
      setIsServerVerifying(false);
    }
  }, [hashAlgorithm, notify]);

  const handleToggleAuditTamperTest = useCallback(async () => {
    if (tamperTestActive && cleanLedgerSnapshotRef.current) {
      const restored = cleanLedgerSnapshotRef.current;
      cleanLedgerSnapshotRef.current = null;
      setTamperTestActive(false);
      setAuditLogs(restored);
      notify(`Restored clean ${hashAlgorithm} HSM rotation audit ledger; hash-chain integrity re-verified.`);
      return;
    }
    const current = auditLogsRef.current;
    if (current.length === 0) return;
    cleanLedgerSnapshotRef.current = current;
    const tampered = current.map((entry, idx) =>
      idx === 0
        ? {
            ...entry,
            newEpoch: entry.newEpoch + 99,
          }
        : entry
    );
    setTamperTestActive(true);
    setExpandedAuditId(tampered[0].auditId);
    setAuditLogs(tampered);
    notify(`Simulated unauthorized epoch alteration on ${tampered[0].auditId} — ${hashAlgorithm} verifier flagged mismatch.`);
  }, [hashAlgorithm, notify, tamperTestActive]);

  const handleRemoteLunaRotationComplete = useCallback(
    async (receipt: LunaRemoteRotationReceiptDto) => {
      const nextTtl = rotationCadence === '15s_live' ? 25 : CADENCE_SECONDS[rotationCadence];
      setNodes((prev) =>
        prev.map((n) =>
          n.id === receipt.nodeId
            ? {
                ...n,
                haState: 'SYNCED',
                rotationStage: 'IDLE',
                keyEpoch: receipt.newEpoch,
                mechanism: receipt.mechanism,
                activeFingerprint: receipt.newFingerprint,
                activeKeyLabel: `${n.partitionLabel.toLowerCase()}_v${receipt.newEpoch}`,
                ttlRemainingSec: nextTtl,
                ttlTotalSec: nextTtl,
                lastRotatedUtc: receipt.timestampUtc,
              }
            : n
        )
      );
      notify(
        `Remote ${receipt.tlsAuth.authMode === 'MTLS_CLIENT_CERT' ? 'mTLS' : 'TLS 1.3'} rotation committed on ${receipt.partitionLabel} (v${receipt.previousEpoch} → v${receipt.newEpoch}) · Audit ${receipt.auditId}.`
      );
      try {
        const res = await fetch(`/api/hsm/audit-logs?algorithm=${encodeURIComponent(hashAlgorithm)}`);
        const data = await res.json();
        if (res.ok && data?.ok && Array.isArray(data.entries)) {
          setAuditLogs(data.entries);
          auditLogsRef.current = data.entries;
          setBackendLedgerSynced(true);
          if (data.activeVerification) {
            setAuditChainReport(data.activeVerification as HsmAuditChainVerificationReport);
          }
        }
      } catch {
        // Local audit ledger remains visible
      }
    },
    [hashAlgorithm, notify, rotationCadence]
  );

  const [multiTenantRefreshSignal, setMultiTenantRefreshSignal] = useState<number>(0);

  const handleMultiTenantAuditSync = useCallback(
    async (notice: string) => {
      setMultiTenantRefreshSignal((v) => v + 1);
      notify(notice);
      try {
        const res = await fetch(`/api/hsm/audit-logs?algorithm=${encodeURIComponent(hashAlgorithm)}`);
        const data = await res.json();
        if (res.ok && data?.ok && Array.isArray(data.entries)) {
          setAuditLogs(data.entries);
          auditLogsRef.current = data.entries;
          setBackendLedgerSynced(true);
          if (data.activeVerification) {
            setAuditChainReport(data.activeVerification as HsmAuditChainVerificationReport);
          }
        }
      } catch {
        // Local audit ledger remains visible
      }
    },
    [hashAlgorithm, notify]
  );

  // Multi-stage cryptographic key partition rotation workflow
  const executePartitionRotation = useCallback(
    async (
      targetNodeId: string,
      triggerMode: 'AUTO' | 'MANUAL',
      overrideMechanism?: HsmCipherMechanism
    ) => {
      if (rotatingIdsRef.current.has(targetNodeId)) return;
      const currentNode = nodesRef.current.find((n) => n.id === targetNodeId);
      if (!currentNode) return;

      rotatingIdsRef.current.add(targetNodeId);
      const startedAt = performance.now();
      const mech = overrideMechanism ?? (triggerMode === 'MANUAL' ? targetMechanism : currentNode.mechanism);
      const nextEpoch = currentNode.keyEpoch + 1;
      const nextTtl = rotationCadence === '15s_live' ? 25 : CADENCE_SECONDS[rotationCadence];

      const setStage = (stage: HsmClusterPartitionNode['rotationStage']) => {
        setNodes((prev) =>
          prev.map((n) =>
            n.id === targetNodeId
              ? { ...n, haState: stage === 'IDLE' ? 'SYNCED' : 'ROTATING', rotationStage: stage }
              : n
          )
        );
      };

      setStage('KEYGEN');
      await new Promise((r) => setTimeout(r, 240));
      setStage('QUORUM_ATTEST');
      await new Promise((r) => setTimeout(r, 240));
      setStage('HA_REPLICATE');
      await new Promise((r) => setTimeout(r, 220));
      if (zeroizeRetiredOnRotate) {
        setStage('ZEROIZE_OLD');
        await new Promise((r) => setTimeout(r, 200));
      }

      const { fingerprint } = await generatePartitionKeyFingerprint(
        currentNode.id,
        currentNode.partitionLabel,
        nextEpoch,
        mech
      );
      const nowUtc = new Date().toISOString();
      const elapsedMs = Math.max(94, Math.round(performance.now() - startedAt));
      const cliCommand = buildVendorRotationCli(currentNode, nextEpoch, mech, zeroizeRetiredOnRotate);

      setNodes((prev) =>
        prev.map((n) =>
          n.id === targetNodeId
            ? {
                ...n,
                haState: 'SYNCED',
                rotationStage: 'IDLE',
                keyEpoch: nextEpoch,
                mechanism: mech,
                activeFingerprint: fingerprint,
                ttlRemainingSec: nextTtl,
                ttlTotalSec: nextTtl,
                lastRotatedUtc: nowUtc,
                wrapLatencyMs: Number((n.wrapLatencyMs * 0.96 + 0.04).toFixed(2)),
              }
            : n
        )
      );

      const coreAudit: Omit<
        HsmPartitionAuditEntry,
        'sha256Proof' | 'sha512Proof' | 'chainPrevHash' | 'chainPrevSha512'
      > = {
        auditId: `HSM-AUD-${new Date().getUTCFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`,
        timestampUtc: nowUtc,
        eventType: triggerMode === 'AUTO' ? 'AUTO_KEY_ROTATION' : 'MANUAL_KEY_ROTATION',
        nodeId: currentNode.id,
        hostname: currentNode.hostname,
        vendor: currentNode.vendor,
        vendorDisplay: currentNode.vendorDisplay,
        partitionLabel: currentNode.partitionLabel,
        slotId: currentNode.slotId,
        mechanism: mech,
        previousEpoch: currentNode.keyEpoch,
        newEpoch: nextEpoch,
        previousFingerprint: currentNode.activeFingerprint,
        newFingerprint: fingerprint,
        triggerSource:
          triggerMode === 'AUTO'
            ? `Auto-Rotation Daemon (${rotationCadence === '15s_live' ? 'Live TTL Policy' : rotationCadence})`
            : 'Operator Manual Key Ceremony',
        quorumWitness: currentNode.quorumPolicy,
        zeroizedRetiredSlot: zeroizeRetiredOnRotate,
        latencyMs: elapsedMs,
        cliCommand,
        status: currentNode.vendor === 'THALES_LUNA_HSM7' ? 'ATTESTED' : 'VERIFIED',
        summary: `${triggerMode === 'AUTO' ? 'Automated' : 'Manual'} partition key rotation on ${currentNode.partitionLabel} (v${currentNode.keyEpoch} -> v${nextEpoch})${zeroizeRetiredOnRotate ? ' with retired slot NIST SP 800-88 purge.' : '.'}`,
      };

      const prevChain256 = auditLogsRef.current[0]?.sha256Proof ?? HSM_AUDIT_GENESIS_HASH;
      const prevChain512 = auditLogsRef.current[0]?.sha512Proof ?? HSM_AUDIT_GENESIS_SHA512;
      const [chainedSha256, chainedSha512] = await Promise.all([
        computeAuditEntryDigest(coreAudit, prevChain256, 'SHA-256'),
        computeAuditEntryDigest(coreAudit, prevChain512, 'SHA-512'),
      ]);
      const newAuditEntry: HsmPartitionAuditEntry = {
        ...coreAudit,
        chainPrevHash: prevChain256,
        chainPrevSha512: prevChain512,
        sha256Proof: chainedSha256,
        sha512Proof: chainedSha512,
      };

      setAuditLogs((prev) => {
        const next = [newAuditEntry, ...prev].slice(0, 60);
        auditLogsRef.current = next;
        return next;
      });
      void fetch('/api/hsm/audit-logs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(coreAudit),
      })
        .then((res) => {
          if (res.ok) setBackendLedgerSynced(true);
        })
        .catch(() => {
          // Local Web Crypto chain remains authoritative if offline
        });
      notify(
        `${triggerMode === 'AUTO' ? 'Auto-rotated' : 'Rotated'} ${currentNode.vendorDisplay} partition ${currentNode.partitionLabel} to epoch v${nextEpoch} (${MECHANISM_LABELS[mech]}) · SHA-256 & SHA-512 chained.`
      );
      rotatingIdsRef.current.delete(targetNodeId);
    },
    [notify, rotationCadence, targetMechanism, zeroizeRetiredOnRotate]
  );

  // Live automated countdown ticker & auto-rotation trigger
  useEffect(() => {
    if (!autoRotateArmed) return;
    const interval = setInterval(() => {
      const dueNodeIds: string[] = [];
      setNodes((prev) =>
        prev.map((n) => {
          if (n.haState === 'ROTATING') return n;
          const nextRemaining = Math.max(0, n.ttlRemainingSec - 1);
          if (nextRemaining === 0 && !rotatingIdsRef.current.has(n.id)) {
            dueNodeIds.push(n.id);
          }
          return { ...n, ttlRemainingSec: nextRemaining };
        })
      );

      if (dueNodeIds.length > 0) {
        dueNodeIds.forEach((id) => {
          void executePartitionRotation(id, 'AUTO');
        });
      }
    }, 1000);

    return () => clearInterval(interval);
  }, [autoRotateArmed, executePartitionRotation]);

  const handleCadenceChange = (nextCadence: HsmRotationCadence) => {
    setRotationCadence(nextCadence);
    const total = nextCadence === '15s_live' ? 30 : CADENCE_SECONDS[nextCadence];
    setNodes((prev) =>
      prev.map((n, idx) => ({
        ...n,
        ttlTotalSec: total,
        ttlRemainingSec:
          nextCadence === '15s_live'
            ? 8 + ((idx * 5) % 20)
            : Math.round(total * (0.28 + ((idx * 13) % 60) / 100)),
      }))
    );
    notify(`Updated cluster auto-rotation cadence to ${nextCadence === '15s_live' ? 'Live 15-30s Policy Cycle' : nextCadence}.`);
  };

  const handleSimulateTtlExpiry = () => {
    setNodes((prev) =>
      prev.map((n, idx) =>
        idx === 0 || idx === 3 ? { ...n, ttlRemainingSec: 2 } : n
      )
    );
    if (!autoRotateArmed) {
      setAutoRotateArmed(true);
    }
    notify('Scheduled immediate TTL expiry (2s) on Thales Luna PAR01 and Nitrokey NetHSM ZRH04.');
  };

  const handleRotateAllVisible = () => {
    const targets = filteredNodes.filter((n) => n.haState !== 'ROTATING');
    targets.forEach((node, idx) => {
      setTimeout(() => {
        void executePartitionRotation(node.id, 'MANUAL');
      }, idx * 140);
    });
  };

  const handleExportEncryptedBackup = async () => {
    setIsExportingBackup(true);
    try {
      const targetNodes =
        backupScope === 'ALL'
          ? nodes
          : backupScope === 'THALES_LUNA_HSM7'
            ? nodes.filter((n) => n.vendor === 'THALES_LUNA_HSM7')
            : backupScope === 'NITROKEY_NETHSM'
              ? nodes.filter((n) => n.vendor === 'NITROKEY_NETHSM')
              : nodes.filter((n) => n.id === backupScope);

      const scopeLabel =
        backupScope === 'ALL'
          ? `Full Hybrid Cluster (${targetNodes.length} Partitions)`
          : backupScope === 'THALES_LUNA_HSM7'
            ? `Thales Luna HSM-7 Cluster (${targetNodes.length} Partitions)`
            : backupScope === 'NITROKEY_NETHSM'
              ? `Nitrokey NetHSM Cluster (${targetNodes.length} Partitions)`
              : `${targetNodes[0]?.partitionLabel ?? backupScope}`;

      const pkg = await buildEncryptedHsmBackupPackage({
        nodes: targetNodes.length > 0 ? targetNodes : nodes,
        scopeLabel,
        wrapProfile: backupWrapProfile,
        passphrase: backupPassphrase,
        custodianTag: backupCustodianTag.trim() || 'CISO-SOVEREIGN-ESCROW',
      });

      setLastBackupReceipt(pkg);
      const filename = `${pkg.backupId.toLowerCase()}.hsm-backup.json`;
      downloadTextFile(filename, JSON.stringify(pkg, null, 2), 'application/json');

      const nowUtc = pkg.createdAtUtc;
      const targetIdSet = new Set(pkg.includedPartitions.map((p) => p.nodeId));
      setNodes((prev) =>
        prev.map((n) => (targetIdSet.has(n.id) ? { ...n, lastBackupUtc: nowUtc } : n))
      );

      const coreBackupAudit: Omit<
        HsmPartitionAuditEntry,
        'sha256Proof' | 'sha512Proof' | 'chainPrevHash' | 'chainPrevSha512'
      > = {
        auditId: `HSM-AUD-${new Date().getUTCFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`,
        timestampUtc: nowUtc,
        eventType: 'ENCRYPTED_BACKUP_EXPORT',
        nodeId: targetNodes.length === 1 ? targetNodes[0].id : 'CLUSTER-EXPORT',
        hostname:
          targetNodes.length === 1
            ? targetNodes[0].hostname
            : 'hybrid-quorum.aegiscore.sec',
        vendor: targetNodes.length === 1 ? targetNodes[0].vendor : 'THALES_LUNA_HSM7',
        vendorDisplay:
          targetNodes.length === 1
            ? targetNodes[0].vendorDisplay
            : 'Hybrid Luna-7 + NetHSM',
        partitionLabel:
          targetNodes.length === 1
            ? targetNodes[0].partitionLabel
            : `${pkg.partitionCount}_PARTITIONS_BUNDLE`,
        slotId:
          targetNodes.length === 1
            ? targetNodes[0].slotId
            : `${targetNodes[0]?.slotId ?? '0x0001'}..${targetNodes[targetNodes.length - 1]?.slotId ?? '0x0103'}`,
        mechanism: 'CKM_AES_KEY_WRAP_KWP',
        previousEpoch: targetNodes[0]?.keyEpoch ?? 1,
        newEpoch: targetNodes[0]?.keyEpoch ?? 1,
        previousFingerprint: 'sha256:pre-wrap-manifest',
        newFingerprint: `sha256:${pkg.manifestSha256.slice(0, 12)}...${pkg.manifestSha256.slice(-8)}`,
        triggerSource: `Encrypted Backup Export (${pkg.custodianTag})`,
        quorumWitness: '3-of-5 Shamir GF(2^8) Split',
        zeroizedRetiredSlot: false,
        latencyMs: 196,
        cliCommand: pkg.restoreCliCommands.join(' && '),
        status: 'ARCHIVED',
        summary: `Exported AES-256-GCM encrypted backup ${filename} covering ${pkg.partitionCount} partition(s) under ${backupWrapProfile}.`,
      };
      const prevChain256 = auditLogsRef.current[0]?.sha256Proof ?? HSM_AUDIT_GENESIS_HASH;
      const prevChain512 = auditLogsRef.current[0]?.sha512Proof ?? HSM_AUDIT_GENESIS_SHA512;
      const [chainedBackup256, chainedBackup512] = await Promise.all([
        computeAuditEntryDigest(coreBackupAudit, prevChain256, 'SHA-256'),
        computeAuditEntryDigest(coreBackupAudit, prevChain512, 'SHA-512'),
      ]);
      const auditEntry: HsmPartitionAuditEntry = {
        ...coreBackupAudit,
        chainPrevHash: prevChain256,
        chainPrevSha512: prevChain512,
        sha256Proof: chainedBackup256,
        sha512Proof: chainedBackup512,
      };

      setAuditLogs((prev) => {
        const next = [auditEntry, ...prev].slice(0, 60);
        auditLogsRef.current = next;
        return next;
      });
      void fetch('/api/hsm/audit-logs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(coreBackupAudit),
      }).catch(() => {});
      setExpandedAuditId(auditEntry.auditId);
      notify(`Downloaded encrypted HSM backup ${filename} (SHA-256: ${pkg.manifestSha256.slice(0, 16)}…).`);
    } finally {
      setIsExportingBackup(false);
    }
  };

  const handleCopyText = (key: string, text: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(text);
    }
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const filteredNodes = useMemo(
    () => (vendorFilter === 'ALL' ? nodes : nodes.filter((n) => n.vendor === vendorFilter)),
    [nodes, vendorFilter]
  );

  const filteredAuditLogs = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    return auditLogs.filter((entry) => {
      if (auditEventFilter !== 'ALL' && entry.eventType !== auditEventFilter) return false;
      if (auditVendorFilter !== 'ALL' && entry.vendor !== auditVendorFilter) return false;
      if (!q) return true;
      return (
        entry.auditId.toLowerCase().includes(q) ||
        entry.partitionLabel.toLowerCase().includes(q) ||
        entry.hostname.toLowerCase().includes(q) ||
        entry.vendorDisplay.toLowerCase().includes(q) ||
        entry.summary.toLowerCase().includes(q) ||
        entry.sha256Proof.toLowerCase().includes(q) ||
        (entry.sha512Proof ? entry.sha512Proof.toLowerCase().includes(q) : false)
      );
    });
  }, [auditLogs, auditEventFilter, auditVendorFilter, auditSearch]);

  const clusterMetrics = useMemo(() => {
    const lunaCount = nodes.filter((n) => n.vendor === 'THALES_LUNA_HSM7').length;
    const netHsmCount = nodes.filter((n) => n.vendor === 'NITROKEY_NETHSM').length;
    const syncedCount = nodes.filter((n) => n.haState === 'SYNCED').length;
    const rotatingCount = nodes.filter((n) => n.haState === 'ROTATING').length;
    const totalOps = nodes.reduce((sum, n) => sum + n.opsPerSec, 0);
    const avgLatency =
      nodes.reduce((sum, n) => sum + n.wrapLatencyMs, 0) / Math.max(1, nodes.length);
    return { lunaCount, netHsmCount, syncedCount, rotatingCount, totalOps, avgLatency };
  }, [nodes]);

  return (
    <div className="space-y-6">
    <section
      aria-label="Thales Luna HSM-7 and Nitrokey NetHSM Cluster Status and Key Rotation"
      className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Header Bar */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono">
            <span className="text-cyan-300 font-semibold">Hardware Security Module Cluster</span>
            <span aria-hidden="true">·</span>
            <span>Thales Luna HSM-7 + Nitrokey NetHSM</span>
            <span aria-hidden="true">·</span>
            <span>FIPS 140-3 Level 3 &amp; Sovereign PKCS#11</span>
          </div>
          <h2 className="text-lg font-semibold text-slate-100 tracking-tight">
            Thales Luna HSM-7 &amp; Nitrokey NetHSM Cluster Command
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Live hardware partition telemetry, automated zero-downtime cryptographic key rotation,
            AES-256-GCM Shamir-wrapped backup export, and immutable rotation audit proofs.
          </p>
        </div>

        {/* Vendor Segmented Filter + Fleet Rotate */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div
            role="tablist"
            aria-label="Filter HSM cluster by hardware vendor"
            className="inline-flex items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg text-xs"
          >
            {(
              [
                { id: 'ALL', label: `All Modules (${nodes.length})` },
                { id: 'THALES_LUNA_HSM7', label: `Luna HSM-7 (${clusterMetrics.lunaCount})` },
                { id: 'NITROKEY_NETHSM', label: `NetHSM (${clusterMetrics.netHsmCount})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={vendorFilter === tab.id}
                onClick={() => setVendorFilter(tab.id)}
                className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  vendorFilter === tab.id
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleRotateAllVisible}
            className="px-3.5 py-2 text-xs font-semibold rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 transition-colors flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Rotate Visible Partitions</span>
          </button>
        </div>
      </div>

      {/* Live Status Notice */}
      {statusBanner && (
        <div className="px-5 py-2.5 bg-slate-900/90 border-b border-slate-800 flex items-center justify-between gap-3 text-xs font-mono text-cyan-200">
          <div className="flex items-center gap-2 min-w-0">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span className="truncate">{statusBanner}</span>
          </div>
          <button
            type="button"
            onClick={() => setStatusBanner(null)}
            className="text-slate-400 hover:text-slate-200 whitespace-nowrap cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Cluster Telemetry KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 divide-y md:divide-y-0 md:divide-x divide-slate-800 border-b border-slate-800 bg-slate-900/40">
        <div className="px-5 py-3.5">
          <div className="text-xs text-slate-400">HA Quorum Health</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-emerald-400">
            {clusterMetrics.syncedCount}/{nodes.length} Synced
          </div>
          <div className="text-[11px] text-slate-500 font-mono tabular-nums">
            {clusterMetrics.rotatingCount > 0
              ? `${clusterMetrics.rotatingCount} rotating live`
              : 'All tamper loops sealed'}
          </div>
        </div>
        <div className="px-5 py-3.5">
          <div className="text-xs text-slate-400">Hybrid Appliances</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-slate-100">
            {clusterMetrics.lunaCount} Luna · {clusterMetrics.netHsmCount} NetHSM
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            Dual-vendor active/active
          </div>
        </div>
        <div className="px-5 py-3.5">
          <div className="text-xs text-slate-400">Aggregate Crypto Ops</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-cyan-300">
            {clusterMetrics.totalOps.toLocaleString()} ops/s
          </div>
          <div className="text-[11px] text-slate-500 font-mono tabular-nums">
            Avg wrap {clusterMetrics.avgLatency.toFixed(2)} ms
          </div>
        </div>
        <div className="px-5 py-3.5">
          <div className="text-xs text-slate-400">Auto-Rotation Daemon</div>
          <div
            className={`mt-1 text-lg font-semibold font-mono ${
              autoRotateArmed ? 'text-emerald-400' : 'text-amber-400'
            }`}
          >
            {autoRotateArmed ? 'Armed' : 'Paused'}
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            {rotationCadence === '15s_live' ? 'Live 15–30s cycle' : `Cadence ${rotationCadence}`}
          </div>
        </div>
        <div className="px-5 py-3.5 col-span-2 md:col-span-1">
          <div className="text-xs text-slate-400">Audit Ledger Entries</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-slate-100">
            {auditLogs.length} Verified
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            {hashAlgorithm} chained{backendLedgerSynced ? ' · API synced' : ''}
          </div>
        </div>
      </div>

      {/* Automated Cryptographic Partition Key Rotation Policy Bar */}
      <div className="px-5 py-4 border-b border-slate-800 bg-slate-900/25 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Automated Cryptographic Partition Key Rotation Engine
            </h3>
            <p className="text-xs text-slate-400">
              Continuously enforces partition key TTLs across Thales Luna HSM-7 and Nitrokey NetHSM slots with quorum attestation and NIST SP 800-88 retired slot purge.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setAutoRotateArmed((v) => !v)}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
                autoRotateArmed
                  ? 'bg-emerald-950/60 border-emerald-700/70 text-emerald-300 hover:bg-emerald-950'
                  : 'bg-amber-950/60 border-amber-700/70 text-amber-300 hover:bg-amber-950'
              }`}
            >
              {autoRotateArmed ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
              <span>{autoRotateArmed ? 'Pause Auto-Rotation' : 'Arm Auto-Rotation'}</span>
            </button>
            <button
              type="button"
              onClick={handleSimulateTtlExpiry}
              className="px-3 py-1.5 text-xs font-medium rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 transition-colors flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
            >
              <Zap className="w-3.5 h-3.5 text-amber-400" />
              <span>Trigger TTL Expiry Drill</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <label className="flex flex-col gap-1">
            <span className="text-slate-400 font-medium">Rotation Cadence Policy</span>
            <select
              value={rotationCadence}
              onChange={(e) => handleCadenceChange(e.target.value as HsmRotationCadence)}
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="15s_live">Live Demo Policy (15–30s TTL)</option>
              <option value="24h">Sovereign High-Assurance (Every 24h)</option>
              <option value="7d">Financial Standard (Every 7 Days)</option>
              <option value="30d">Compliance Baseline (Every 30 Days)</option>
            </select>
          </label>

          <label className="flex flex-col gap-1">
            <span className="text-slate-400 font-medium">Manual / Next-Epoch PKCS#11 Mechanism</span>
            <select
              value={targetMechanism}
              onChange={(e) => setTargetMechanism(e.target.value as HsmCipherMechanism)}
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
            >
              {(Object.keys(MECHANISM_LABELS) as HsmCipherMechanism[]).map((mech) => (
                <option key={mech} value={mech}>
                  {mech} · {MECHANISM_LABELS[mech]}
                </option>
              ))}
            </select>
          </label>

          <div className="flex flex-col justify-between gap-1">
            <span className="text-slate-400 font-medium">Retired Key Sanitization</span>
            <button
              type="button"
              onClick={() => setZeroizeRetiredOnRotate((v) => !v)}
              className={`px-3 py-2 rounded-lg border text-left font-mono transition-colors flex items-center justify-between cursor-pointer ${
                zeroizeRetiredOnRotate
                  ? 'bg-slate-900 border-emerald-800/80 text-emerald-300'
                  : 'bg-slate-900 border-slate-800 text-slate-400'
              }`}
            >
              <span>NIST SP 800-88 Slot Zeroization</span>
              <span className="font-semibold">{zeroizeRetiredOnRotate ? 'ENABLED' : 'OFF'}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Hardware Security Module Cluster Partition Status Matrix */}
      <div className="overflow-x-auto border-b border-slate-800">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 bg-slate-900/60 text-slate-400 font-medium">
              <th className="py-3 px-4">HSM Appliance &amp; Site</th>
              <th className="py-3 px-4">Partition &amp; Key Epoch</th>
              <th className="py-3 px-4">Active Cipher &amp; Fingerprint</th>
              <th className="py-3 px-4">TTL &amp; Rotation Stage</th>
              <th className="py-3 px-4 text-right">Perf / Thermal</th>
              <th className="py-3 px-4 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {filteredNodes.map((node) => {
              const isRotating = node.haState === 'ROTATING';
              const stageInfo = STAGE_PROGRESS[node.rotationStage];
              const ttlPct = Math.max(
                0,
                Math.min(100, Math.round((node.ttlRemainingSec / Math.max(1, node.ttlTotalSec)) * 100))
              );
              const isTtlUrgent = !isRotating && ttlPct <= 25;

              return (
                <tr
                  key={node.id}
                  className="hover:bg-slate-900/50 transition-colors align-top"
                >
                  <td className="py-3.5 px-4">
                    <div className="flex items-center gap-2">
                      <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                      <span className="font-semibold text-slate-100">{node.vendorDisplay}</span>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className="font-mono text-cyan-300">{node.id}</span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-400 font-mono">
                      {node.applianceModel} · {node.firmware}
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-500">
                      {node.site} · {node.jurisdiction} · {node.certification}
                    </div>
                  </td>

                  <td className="py-3.5 px-4 font-mono">
                    <div className="text-slate-100 font-semibold">{node.partitionLabel}</div>
                    <div className="mt-0.5 text-[11px] text-slate-400 tabular-nums">
                      Slot {node.slotId} · Epoch <span className="text-cyan-300">v{node.keyEpoch}</span> · {node.haGroup}
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-500">
                      Quorum: {node.quorumPolicy} · Tamper:{' '}
                      <span className={node.tamperStatus === 'SEALED' ? 'text-emerald-400' : 'text-amber-400'}>
                        {node.tamperStatus}
                      </span>
                    </div>
                  </td>

                  <td className="py-3.5 px-4 font-mono">
                    <div className="text-slate-200">{MECHANISM_LABELS[node.mechanism]}</div>
                    <div className="mt-0.5 text-[11px] text-slate-400">{node.activeKeyLabel}</div>
                    <div className="mt-0.5 text-[11px] text-slate-500 truncate max-w-[220px]" title={node.activeFingerprint}>
                      {node.activeFingerprint}
                    </div>
                  </td>

                  <td className="py-3.5 px-4 min-w-[180px]">
                    <div className="flex items-center justify-between text-[11px] font-mono tabular-nums mb-1.5">
                      <span
                        className={
                          isRotating
                            ? 'text-cyan-300 font-semibold'
                            : isTtlUrgent
                              ? 'text-amber-400 font-semibold'
                              : 'text-emerald-400'
                        }
                      >
                        {isRotating ? stageInfo.label : 'SYNCED'}
                      </span>
                      <span className="text-slate-400 flex items-center gap-1">
                        <Clock className="w-3 h-3" />
                        {isRotating ? `${stageInfo.pct}%` : formatTtl(node.ttlRemainingSec)}
                      </span>
                    </div>
                    <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden border border-slate-800">
                      <div
                        className={`h-full transition-all duration-300 ${
                          isRotating
                            ? 'bg-cyan-400'
                            : isTtlUrgent
                              ? 'bg-amber-400'
                              : 'bg-emerald-500'
                        }`}
                        style={{ width: `${isRotating ? stageInfo.pct : ttlPct}%` }}
                      />
                    </div>
                    <div className="mt-1 text-[10px] font-mono text-slate-500 tabular-nums">
                      Rotated {node.lastRotatedUtc.slice(11, 19)} UTC
                    </div>
                  </td>

                  <td className="py-3.5 px-4 text-right font-mono tabular-nums">
                    <div className="text-slate-100">{node.opsPerSec.toLocaleString()} ops/s</div>
                    <div className="mt-0.5 text-[11px] text-cyan-300">{node.wrapLatencyMs.toFixed(2)} ms wrap</div>
                    <div className="mt-0.5 text-[11px] text-slate-500 inline-flex items-center justify-end gap-1">
                      <Thermometer className="w-3 h-3" />
                      <span>
                        {node.tempCelsius}°C · {node.batteryVolts.toFixed(2)}V
                      </span>
                    </div>
                  </td>

                  <td className="py-3.5 px-4 text-right">
                    <div className="inline-flex items-center justify-end gap-1.5">
                      <button
                        type="button"
                        disabled={isRotating}
                        onClick={() => void executePartitionRotation(node.id, 'MANUAL')}
                        className="px-2.5 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 disabled:opacity-50 border border-slate-700 text-slate-200 font-medium transition-colors flex items-center gap-1 whitespace-nowrap cursor-pointer"
                      >
                        <KeyRound className={`w-3 h-3 text-cyan-400 ${isRotating ? 'animate-spin' : ''}`} />
                        <span>{isRotating ? 'Rotating' : 'Rotate'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setBackupScope(node.id);
                          notify(`Selected partition ${node.partitionLabel} for AES-256-GCM encrypted backup export.`);
                        }}
                        className="px-2.5 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-slate-100 font-medium transition-colors flex items-center gap-1 whitespace-nowrap cursor-pointer"
                      >
                        <Lock className="w-3 h-3 text-emerald-400" />
                        <span>Backup</span>
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Secure Encrypted Partition Backup Export Module */}
      <div className="px-5 py-4 border-b border-slate-800 bg-slate-900/20 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Secure Cryptographic Partition Backup Export
            </h3>
            <p className="text-xs text-slate-400">
              Encrypts HSM partition key material envelopes locally via Web Crypto PBKDF2-HMAC-SHA256 (210,000 iterations) + AES-256-GCM with Shamir 3-of-5 custodian commitments and vendor restore CLI commands.
            </p>
          </div>
          <button
            type="button"
            disabled={isExportingBackup}
            onClick={() => void handleExportEncryptedBackup()}
            className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-slate-950 text-xs font-semibold transition-colors flex items-center gap-1.5 whitespace-nowrap cursor-pointer self-start md:self-auto"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{isExportingBackup ? 'Encrypting Archive...' : 'Export Encrypted Backup (.json)'}</span>
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
          <label className="flex flex-col gap-1">
            <span className="text-slate-400 font-medium">Partition Backup Scope</span>
            <select
              value={backupScope}
              onChange={(e) => setBackupScope(e.target.value)}
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-emerald-500"
            >
              <option value="ALL">Full Hybrid Cluster ({nodes.length} Partitions)</option>
              <option value="THALES_LUNA_HSM7">Thales Luna HSM-7 Only ({clusterMetrics.lunaCount})</option>
              <option value="NITROKEY_NETHSM">Nitrokey NetHSM Only ({clusterMetrics.netHsmCount})</option>
              {nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.id} · {n.partitionLabel}
                </option>
              ))}
            </select>
          </label>

          <label className="flex flex-col gap-1">
            <span className="text-slate-400 font-medium">Cryptographic Wrapping Profile</span>
            <select
              value={backupWrapProfile}
              onChange={(e) => setBackupWrapProfile(e.target.value as HsmBackupWrapProfile)}
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-emerald-500"
            >
              <option value="AES_256_GCM_SHAMIR_3OF5">AES-256-GCM + Shamir 3-of-5 KEK</option>
              <option value="ML_KEM_1024_HYBRID_KWP">ML-KEM-1024 Hybrid + AES-256-KWP</option>
            </select>
          </label>

          <label className="flex flex-col gap-1">
            <span className="text-slate-400 font-medium">Custodian Escrow Identifier</span>
            <input
              type="text"
              value={backupCustodianTag}
              onChange={(e) => setBackupCustodianTag(e.target.value)}
              placeholder="CISO-SOVEREIGN-ESCROW-EU"
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-emerald-500"
            />
          </label>

          <label className="flex flex-col gap-1">
            <span className="text-slate-400 font-medium">Envelope Wrapping Passphrase</span>
            <input
              type="password"
              value={backupPassphrase}
              onChange={(e) => setBackupPassphrase(e.target.value)}
              placeholder="Enter ceremony wrapping passphrase"
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-emerald-500"
            />
          </label>
        </div>

        {/* Last Verified Encrypted Backup Receipt */}
        {lastBackupReceipt && (
          <div className="p-3.5 rounded-lg bg-slate-900 border border-slate-800 space-y-2.5 text-xs font-mono">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 text-emerald-300">
                <ShieldCheck className="w-4 h-4 shrink-0" />
                <span className="font-semibold">Backup Verified: {lastBackupReceipt.backupId}</span>
                <span className="text-slate-500" aria-hidden="true">·</span>
                <span className="text-slate-300">{lastBackupReceipt.scopeLabel}</span>
              </div>
              <button
                type="button"
                onClick={() =>
                  handleCopyText(
                    'backup-cli',
                    lastBackupReceipt.restoreCliCommands.join('\n')
                  )
                }
                className="px-2.5 py-1 rounded bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 flex items-center gap-1 cursor-pointer"
              >
                {copiedKey === 'backup-cli' ? (
                  <Check className="w-3 h-3 text-emerald-400" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>{copiedKey === 'backup-cli' ? 'Copied CLI' : 'Copy Restore CLI'}</span>
              </button>
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-2 text-[11px] text-slate-400">
              <div className="truncate" title={lastBackupReceipt.manifestSha256}>
                Manifest SHA-256: <span className="text-cyan-300">{lastBackupReceipt.manifestSha256}</span>
              </div>
              <div className="truncate">
                AES-256-GCM IV: <span className="text-slate-200">{lastBackupReceipt.cryptoEnvelope.ivHex}</span> · Salt:{' '}
                <span className="text-slate-200">{lastBackupReceipt.cryptoEnvelope.saltHex.slice(0, 16)}…</span>
              </div>
            </div>
            <div className="text-[11px] text-slate-300 bg-slate-950 border border-slate-800/80 rounded px-3 py-2 overflow-x-auto">
              {lastBackupReceipt.restoreCliCommands.map((cmd, idx) => (
                <div key={idx} className="whitespace-nowrap">
                  {cmd}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Automated HSM Key Partition Rotation Audit View with Dual SHA-256 / SHA-512 Integrity Verification */}
      <div className="p-5 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Automated HSM Key Partition Rotation Audit Log &amp; SHA-256 / SHA-512 Integrity Verifier
            </h3>
            <p className="text-xs text-slate-400">
              Dual-chained SHA-256 &amp; SHA-512 custody ledger continuously auditing Thales Luna HSM-7 and Nitrokey NetHSM partition rotations, retired slot zeroizations, and AES-256-GCM backup exports.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                placeholder="Search partition, vendor, hash..."
                aria-label="Search HSM key partition rotation audit logs"
                className="bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-52"
              />
            </div>

            <select
              value={auditVendorFilter}
              onChange={(e) => setAuditVendorFilter(e.target.value as 'ALL' | HsmVendor)}
              aria-label="Filter HSM audit log vendor"
              className="bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All HSM Vendors</option>
              <option value="THALES_LUNA_HSM7">Thales Luna HSM-7</option>
              <option value="NITROKEY_NETHSM">Nitrokey NetHSM</option>
            </select>

            <select
              value={auditEventFilter}
              onChange={(e) => setAuditEventFilter(e.target.value as 'ALL' | HsmAuditEventType)}
              aria-label="Filter HSM audit log event type"
              className="bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Events</option>
              <option value="AUTO_KEY_ROTATION">Auto Rotation</option>
              <option value="MANUAL_KEY_ROTATION">Manual Rotation</option>
              <option value="ENCRYPTED_BACKUP_EXPORT">Encrypted Backup</option>
              <option value="SLOT_ZEROIZATION">Slot Zeroization</option>
            </select>

            <button
              type="button"
              onClick={() =>
                downloadTextFile(
                  `hsm-rotation-audit-${hashAlgorithm.toLowerCase()}-${new Date().toISOString().slice(0, 10)}.json`,
                  JSON.stringify(filteredAuditLogs, null, 2),
                  'application/json'
                )
              }
              className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-200 flex items-center gap-1 whitespace-nowrap cursor-pointer"
            >
              <FileJson className="w-3.5 h-3.5 text-cyan-400" />
              <span>Export JSON</span>
            </button>

            <button
              type="button"
              onClick={() =>
                downloadTextFile(
                  `hsm-rotation-audit-${hashAlgorithm.toLowerCase()}-${new Date().toISOString().slice(0, 10)}.csv`,
                  formatAuditLogsCsv(filteredAuditLogs),
                  'text/csv'
                )
              }
              className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-200 flex items-center gap-1 whitespace-nowrap cursor-pointer"
            >
              <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>

        {/* Continuous SHA-256 / SHA-512 Hash-Chain Integrity Verification Strip */}
        <div
          className={`hsm-audit-verify-bar rounded-lg border px-3.5 py-2.5 flex flex-col xl:flex-row xl:items-center justify-between gap-2.5 text-xs ${
            auditChainReport?.chainIntact === false
              ? 'hsm-hash-tamper-pulse border-rose-800 bg-rose-950/35 text-rose-200'
              : 'border-slate-800 bg-slate-900/60 text-slate-200'
          }`}
        >
          <div className="flex items-start md:items-center gap-2.5 min-w-0">
            {auditChainReport?.chainIntact === false ? (
              <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5 md:mt-0" />
            ) : (
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5 md:mt-0" />
            )}
            <div className="font-mono text-[11px] tabular-nums">
              {isVerifyingChain || isServerVerifying ? (
                <span className="text-cyan-300">
                  {isServerVerifying
                    ? `Attesting ${hashAlgorithm} custody chain on Node.js server…`
                    : `Re-computing Web Crypto ${hashAlgorithm} hash chain…`}
                </span>
              ) : auditChainReport ? (
                <span>
                  <span
                    className={
                      auditChainReport.chainIntact ? 'text-emerald-400 font-semibold' : 'text-rose-400 font-semibold'
                    }
                  >
                    {auditChainReport.chainIntact
                      ? `${auditChainReport.algorithm} CHAIN VERIFIED`
                      : `${auditChainReport.algorithm} INTEGRITY MISMATCH`}
                  </span>
                  <span className="text-slate-500 mx-1.5" aria-hidden="true">·</span>
                  <span>
                    {auditChainReport.verifiedCount}/{auditChainReport.totalEntries} entries valid
                  </span>
                  <span className="text-slate-500 mx-1.5" aria-hidden="true">·</span>
                  <span className="text-cyan-300">
                    {auditChainReport.verifiedBy === 'SERVER_NODE_CRYPTO'
                      ? 'Server Node Crypto'
                      : 'Web Crypto'}
                  </span>
                  <span className="text-slate-500 mx-1.5" aria-hidden="true">·</span>
                  <span className="text-slate-400">
                    {auditChainReport.verifiedAtUtc.slice(11, 19)} UTC ({auditChainReport.latencyMs}ms)
                  </span>
                </span>
              ) : (
                <span className="text-slate-400">Initializing {hashAlgorithm} ledger check…</span>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <div
              role="group"
              aria-label="Select cryptographic integrity hash algorithm"
              className="inline-flex items-center rounded-md border border-slate-700 bg-slate-950 p-0.5 text-[11px] font-mono"
            >
              {(['SHA-256', 'SHA-512'] as const).map((alg) => (
                <button
                  key={alg}
                  type="button"
                  onClick={() => setHashAlgorithm(alg)}
                  className={`px-2 py-0.5 rounded transition-colors cursor-pointer whitespace-nowrap ${
                    hashAlgorithm === alg
                      ? 'bg-cyan-500/20 text-cyan-200 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {alg}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => void handleManualVerifyAuditChain()}
              disabled={isVerifyingChain}
              className="px-2.5 py-1 rounded-md border border-cyan-700/80 bg-cyan-950/60 hover:bg-cyan-900/60 text-cyan-200 text-[11px] font-medium flex items-center gap-1 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RefreshCw className={`w-3 h-3 ${isVerifyingChain ? 'animate-spin' : ''}`} />
              <span>Verify Locally</span>
            </button>
            <button
              type="button"
              onClick={() => void handleServerVerifyAuditChain()}
              disabled={isServerVerifying}
              className="px-2.5 py-1 rounded-md border border-fuchsia-500/60 bg-fuchsia-950/50 hover:bg-fuchsia-900/50 text-fuchsia-200 text-[11px] font-medium flex items-center gap-1 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Server className={`w-3 h-3 ${isServerVerifying ? 'animate-pulse' : ''}`} />
              <span>Server Verify</span>
            </button>
            <button
              type="button"
              onClick={() => void handleToggleAuditTamperTest()}
              className={`px-2.5 py-1 rounded-md border text-[11px] font-medium whitespace-nowrap shrink-0 cursor-pointer transition-colors ${
                tamperTestActive
                  ? 'border-emerald-700 bg-emerald-950/60 text-emerald-300 hover:bg-emerald-900/60'
                  : 'border-amber-800/80 bg-amber-950/40 text-amber-300 hover:bg-amber-900/50'
              }`}
            >
              {tamperTestActive ? 'Restore Clean Ledger' : 'Simulate Tamper Test'}
            </button>
          </div>
        </div>

        {filteredAuditLogs.length === 0 ? (
          <div className="py-10 text-center border border-slate-800 rounded-lg bg-slate-900/30">
            <ShieldAlert className="w-5 h-5 text-slate-500 mx-auto mb-2" />
            <p className="text-xs text-slate-400">
              No HSM key partition audit entries match the current filter.
            </p>
            <button
              type="button"
              onClick={() => {
                setAuditSearch('');
                setAuditEventFilter('ALL');
                setAuditVendorFilter('ALL');
              }}
              className="mt-2 px-3 py-1.5 text-xs rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 cursor-pointer"
            >
              Reset Audit Filters
            </button>
          </div>
        ) : (
          <div className="border border-slate-800 rounded-lg overflow-hidden">
            <div className={`overflow-x-auto ${compact ? 'max-h-[340px] overflow-y-auto' : ''}`}>
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-900/70 text-slate-400 font-medium">
                    <th className="py-2.5 px-3 w-8"></th>
                    <th className="py-2.5 px-3">Timestamp (UTC)</th>
                    <th className="py-2.5 px-3">Event &amp; Vendor</th>
                    <th className="py-2.5 px-3">Partition / Slot</th>
                    <th className="py-2.5 px-3">Epoch Transition</th>
                    <th className="py-2.5 px-3">Quorum &amp; Trigger</th>
                    <th className="py-2.5 px-3 text-right">{hashAlgorithm} Integrity</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 font-mono">
                  {filteredAuditLogs.map((entry) => {
                    const isExpanded = expandedAuditId === entry.auditId;
                    const entryVer = auditChainReport?.byAuditId[entry.auditId];
                    const isSha512 = hashAlgorithm === 'SHA-512';
                    const activeStoredDigest = isSha512
                      ? entry.sha512Proof || 'Pending SHA-512 seal…'
                      : entry.sha256Proof;
                    const activePrevHash = isSha512
                      ? entry.chainPrevSha512 || HSM_AUDIT_GENESIS_SHA512
                      : entry.chainPrevHash || HSM_AUDIT_GENESIS_HASH;
                    const companionLabel = isSha512 ? 'SHA-256' : 'SHA-512';
                    const companionDigest = isSha512
                      ? entry.sha256Proof
                      : entry.sha512Proof || 'Pending…';
                    const eventLabel =
                      entry.eventType === 'AUTO_KEY_ROTATION'
                        ? 'Auto Rotation'
                        : entry.eventType === 'MANUAL_KEY_ROTATION'
                          ? 'Manual Rotation'
                          : entry.eventType === 'ENCRYPTED_BACKUP_EXPORT'
                            ? 'Backup Export'
                            : 'Slot Zeroization';
                    const eventColor =
                      entry.eventType === 'ENCRYPTED_BACKUP_EXPORT'
                        ? 'text-emerald-300'
                        : entry.eventType === 'AUTO_KEY_ROTATION'
                          ? 'text-cyan-300'
                          : 'text-violet-300';

                    return (
                      <React.Fragment key={entry.auditId}>
                        <tr
                          onClick={() =>
                            setExpandedAuditId(isExpanded ? null : entry.auditId)
                          }
                          className={`transition-colors cursor-pointer ${
                            entryVer && !entryVer.valid
                              ? 'bg-rose-950/25 hover:bg-rose-950/40'
                              : 'hover:bg-slate-900/60'
                          }`}
                        >
                          <td className="py-2.5 px-3 text-slate-500">
                            {isExpanded ? (
                              <ChevronDown className="w-3.5 h-3.5" />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5" />
                            )}
                          </td>
                          <td className="py-2.5 px-3 text-slate-300 tabular-nums whitespace-nowrap">
                            {entry.timestampUtc.replace('T', ' ').slice(0, 19)}
                          </td>
                          <td className="py-2.5 px-3">
                            <span className={`font-semibold ${eventColor}`}>{eventLabel}</span>
                            <span className="text-slate-600 mx-1.5" aria-hidden="true">·</span>
                            <span className="text-slate-300">{entry.vendorDisplay}</span>
                          </td>
                          <td className="py-2.5 px-3 text-slate-200">
                            {entry.partitionLabel}{' '}
                            <span className="text-slate-500">({entry.slotId})</span>
                          </td>
                          <td className="py-2.5 px-3 tabular-nums text-slate-300">
                            {entry.eventType === 'ENCRYPTED_BACKUP_EXPORT' ? (
                              <span className="text-emerald-400">Encrypted Snapshot</span>
                            ) : (
                              <span>
                                v{entry.previousEpoch} →{' '}
                                <span className="text-cyan-300 font-semibold">v{entry.newEpoch}</span>
                              </span>
                            )}
                          </td>
                          <td className="py-2.5 px-3 text-slate-400 font-sans">
                            {entry.quorumWitness} · {entry.triggerSource}
                          </td>
                          <td className="py-2.5 px-3 text-right whitespace-nowrap">
                            {entryVer ? (
                              entryVer.valid ? (
                                <span className="text-emerald-400 font-semibold">
                                  {hashAlgorithm} PASS · {entry.status}
                                </span>
                              ) : (
                                <span className="text-rose-400 font-semibold">
                                  HASH MISMATCH
                                </span>
                              )
                            ) : (
                              <span className="text-slate-400">CHECKING…</span>
                            )}
                          </td>
                        </tr>
                        {isExpanded && (
                          <tr className="bg-slate-900/40">
                            <td colSpan={7} className="px-6 py-3 text-[11px] space-y-2">
                              <div className="text-slate-300 font-sans">{entry.summary}</div>
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-slate-400">
                                <div>
                                  Audit ID: <span className="text-slate-200">{entry.auditId}</span> · Mechanism:{' '}
                                  <span className="text-cyan-300">{MECHANISM_LABELS[entry.mechanism]}</span>
                                </div>
                                <div>
                                  Latency: <span className="text-slate-200 tabular-nums">{entry.latencyMs} ms</span> · Retired Slot Zeroized:{' '}
                                  <span className="text-slate-200">{entry.zeroizedRetiredSlot ? 'Yes (NIST SP 800-88)' : 'N/A'}</span>
                                </div>
                                <div className="truncate" title={activeStoredDigest}>
                                  Stored {hashAlgorithm}: <span className="text-cyan-300">{activeStoredDigest}</span>
                                </div>
                                <div className="truncate" title={entryVer?.recomputedDigest || ''}>
                                  Recomputed {hashAlgorithm}:{' '}
                                  <span className={entryVer?.digestMatches ? 'text-emerald-300' : 'text-rose-300'}>
                                    {entryVer?.recomputedDigest ?? 'Pending…'}
                                  </span>
                                </div>
                                <div className="truncate" title={activePrevHash}>
                                  Prev Chain Hash ({hashAlgorithm}):{' '}
                                  <span className={entryVer?.chainLinkMatches ? 'text-slate-300' : 'text-amber-300'}>
                                    {activePrevHash}
                                  </span>
                                </div>
                                <div className="truncate" title={companionDigest}>
                                  Companion {companionLabel}: <span className="text-fuchsia-300">{companionDigest}</span>
                                </div>
                                <div className="truncate md:col-span-2" title={entry.newFingerprint}>
                                  New Key Fingerprint: <span className="text-emerald-300">{entry.newFingerprint}</span>
                                </div>
                              </div>
                              <div className="flex items-center justify-between gap-2 bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-300">
                                <code className="truncate">{entry.cliCommand}</code>
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleCopyText(entry.auditId, entry.cliCommand);
                                  }}
                                  className="px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 shrink-0 cursor-pointer"
                                >
                                  {copiedKey === entry.auditId ? 'Copied' : 'Copy CLI'}
                                </button>
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </section>

    {/* Real-Time Thales Luna HSM-7 Hardware Performance Monitor & Key-Partition Latency Chart */}
    <LunaHsmHardwarePerfMonitor nodes={nodes} compact={compact} />

    {/* Thales Luna HSM-7 Remote Partition Rotation REST API (TLS 1.3 & mTLS Client Cert) */}
    <LunaHsmRemoteMtlsRotationPanel
      compact={compact}
      onRemoteRotationComplete={(receipt) => void handleRemoteLunaRotationComplete(receipt)}
    />

    {/* Dedicated Guided Configuration Wizard for Multi-Tenant Luna-7 / NetHSM Slot Allocation & mTLS Cert Rotation */}
    <HsmSlotAndMtlsConfigWizard
      compact={compact}
      refreshSignal={multiTenantRefreshSignal}
      onWizardCommitted={(notice) => void handleMultiTenantAuditSync(notice)}
    />

    {/* Multi-Tenant Cryptographic Key Partitioning & Open-Source HSM Security Solutions Hub */}
    <MultiTenantHsmAndOssSecurityHub
      compact={compact}
      refreshSignal={multiTenantRefreshSignal}
      onAuditLedgerUpdated={(notice) => void handleMultiTenantAuditSync(notice)}
    />

    {/* Encrypted HSM Backup Vault Viewer with Cryptographic Partition Verification & Recovery Logs */}
    <HsmBackupVaultViewer incomingBackup={lastBackupReceipt} compact={compact} />

    {/* Thales Luna HSM-7 Automated Encryption Key Recovery Test Suite & Continuous Backup Verifier */}
    <LunaHsmRecoveryTestSuitePanel latestBackup={lastBackupReceipt} compact={compact} />
    </div>
  );
};

export default HsmClusterCommandPanel;
