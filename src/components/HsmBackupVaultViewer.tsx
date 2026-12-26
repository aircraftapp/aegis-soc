import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  FileJson,
  FileSpreadsheet,
  KeyRound,
  Lock,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import {
  buildEncryptedHsmBackupPackage,
  DEFAULT_VAULT_CEREMONY_PASSPHRASE,
  EncryptedHsmBackupPackage,
  formatVaultRecoveryLogsCsv,
  HsmVaultArchiveRecord,
  HsmVaultRecoveryEventType,
  HsmVaultRecoveryLogEntry,
  INITIAL_HYBRID_HSM_CLUSTER,
  INITIAL_VAULT_RECOVERY_LOGS,
  MECHANISM_LABELS,
  verifyEncryptedHsmBackupPackage,
} from '../utils/hsmClusterCrypto';

interface HsmBackupVaultViewerProps {
  incomingBackup?: EncryptedHsmBackupPackage | null;
  compact?: boolean;
}

function downloadFile(filename: string, content: string, mimeType: string) {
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

const STORAGE_TIER_LABELS: Record<HsmVaultArchiveRecord['storageTier'], string> = {
  SOVEREIGN_WORM_S3: 'Sovereign WORM S3',
  AIRGAP_OPTICAL_VAULT: 'Air-Gap Optical Vault',
  EU_COLD_ESCROW: 'EU Cold Escrow',
};

export const HsmBackupVaultViewer: React.FC<HsmBackupVaultViewerProps> = ({
  incomingBackup = null,
  compact = false,
}) => {
  const [archives, setArchives] = useState<HsmVaultArchiveRecord[]>([]);
  const [selectedArchiveId, setSelectedArchiveId] = useState<string>('');
  const [isInitializingVault, setIsInitializingVault] = useState<boolean>(true);
  const [verifyPassphrase, setVerifyPassphrase] = useState<string>(DEFAULT_VAULT_CEREMONY_PASSPHRASE);
  const [isVerifying, setIsVerifying] = useState<boolean>(false);
  const [checkedSharesByArchive, setCheckedSharesByArchive] = useState<Record<string, number[]>>({});
  const [recoveryLogs, setRecoveryLogs] = useState<HsmVaultRecoveryLogEntry[]>(
    INITIAL_VAULT_RECOVERY_LOGS
  );
  const [logSearch, setLogSearch] = useState<string>('');
  const [logFilter, setLogFilter] = useState<'ALL' | HsmVaultRecoveryEventType>('ALL');
  const [expandedLogId, setExpandedLogId] = useState<string | null>(
    INITIAL_VAULT_RECOVERY_LOGS[0].logId
  );
  const [vaultNotice, setVaultNotice] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const lastIngestedBackupIdRef = useRef<string | null>(null);

  // Seed cryptographically valid AES-256-GCM vault archives using Web Crypto on mount
  useEffect(() => {
    let active = true;
    async function seedVault() {
      const lunaNodes = INITIAL_HYBRID_HSM_CLUSTER.filter(
        (n) => n.vendor === 'THALES_LUNA_HSM7'
      );
      const netHsmNodes = INITIAL_HYBRID_HSM_CLUSTER.filter(
        (n) => n.vendor === 'NITROKEY_NETHSM'
      );

      const [hybridPkg, lunaPkg, netHsmPkg] = await Promise.all([
        buildEncryptedHsmBackupPackage({
          nodes: INITIAL_HYBRID_HSM_CLUSTER,
          scopeLabel: 'Full Hybrid Cluster (6 Partitions)',
          wrapProfile: 'AES_256_GCM_SHAMIR_3OF5',
          passphrase: DEFAULT_VAULT_CEREMONY_PASSPHRASE,
          custodianTag: 'CISO-SOVEREIGN-ESCROW-EU',
        }),
        buildEncryptedHsmBackupPackage({
          nodes: lunaNodes,
          scopeLabel: 'Thales Luna HSM-7 Primary Quorum (3 Partitions)',
          wrapProfile: 'ML_KEM_1024_HYBRID_KWP',
          passphrase: DEFAULT_VAULT_CEREMONY_PASSPHRASE,
          custodianTag: 'LUNA7-PED-ESCROW-PAR-FRA',
        }),
        buildEncryptedHsmBackupPackage({
          nodes: netHsmNodes,
          scopeLabel: 'Nitrokey NetHSM Sovereign Vault (3 Partitions)',
          wrapProfile: 'AES_256_GCM_SHAMIR_3OF5',
          passphrase: DEFAULT_VAULT_CEREMONY_PASSPHRASE,
          custodianTag: 'NETHSM-SHAMIR-COLD-LUX',
        }),
      ]);

      const hybridReport = await verifyEncryptedHsmBackupPackage(
        hybridPkg,
        DEFAULT_VAULT_CEREMONY_PASSPHRASE
      );

      if (!active) return;

      const seeded: HsmVaultArchiveRecord[] = [
        {
          id: hybridPkg.backupId,
          storageTier: 'SOVEREIGN_WORM_S3',
          storageLocation: 'Paris PA4 + Luxembourg WORM Mirror',
          retentionPolicy: '7-Year DORA / SecNumCloud Immutable Lock',
          packageData: hybridPkg,
          verificationState: hybridReport.manifestDigestMatch && hybridReport.aesGcmAuthTagValid
            ? 'VERIFIED'
            : 'PENDING',
          lastVerification: hybridReport,
        },
        {
          id: lunaPkg.backupId,
          storageTier: 'AIRGAP_OPTICAL_VAULT',
          storageLocation: 'Frankfurt DE-CIX Air-Gapped Safe',
          retentionPolicy: '10-Year FIPS 140-3 L3 Key Escrow',
          packageData: lunaPkg,
          verificationState: 'PENDING',
          lastVerification: null,
        },
        {
          id: netHsmPkg.backupId,
          storageTier: 'EU_COLD_ESCROW',
          storageLocation: 'Zurich ZH4 Sovereign Custody Cage',
          retentionPolicy: '5-Year FINMA / NIS2 Encrypted Archive',
          packageData: netHsmPkg,
          verificationState: 'PENDING',
          lastVerification: null,
        },
      ];

      setArchives(seeded);
      setSelectedArchiveId(seeded[0].id);
      setCheckedSharesByArchive({ [seeded[0].id]: [1, 2, 3] });
      setIsInitializingVault(false);
    }

    void seedVault();
    return () => {
      active = false;
    };
  }, []);

  // Automatically ingest newly exported backups created in HsmClusterCommandPanel
  useEffect(() => {
    if (!incomingBackup || incomingBackup.backupId === lastIngestedBackupIdRef.current) return;
    lastIngestedBackupIdRef.current = incomingBackup.backupId;

    const newRecord: HsmVaultArchiveRecord = {
      id: incomingBackup.backupId,
      storageTier: 'SOVEREIGN_WORM_S3',
      storageLocation: 'Live Operator Export Vault (Session Memory)',
      retentionPolicy: 'Active Session Custody · Ready for Verification',
      packageData: incomingBackup,
      verificationState: 'PENDING',
      lastVerification: null,
    };

    setArchives((prev) => [newRecord, ...prev.filter((a) => a.id !== incomingBackup.backupId)]);
    setSelectedArchiveId(incomingBackup.backupId);
    setRecoveryLogs((prev) => [
      {
        logId: `VLT-REC-${new Date().getUTCFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`,
        timestampUtc: new Date().toISOString(),
        eventType: 'ARCHIVE_INGESTED',
        backupId: incomingBackup.backupId,
        partitionLabel:
          incomingBackup.partitionCount === 1
            ? incomingBackup.includedPartitions[0].partitionLabel
            : `${incomingBackup.partitionCount}_PARTITIONS_BUNDLE`,
        slotId: incomingBackup.includedPartitions[0]?.slotId ?? '0x0001',
        manifestSha256: incomingBackup.manifestSha256,
        aesGcmCheck: 'N/A',
        shamirSharesPresented: '0 of 5 (Pending Check-In)',
        operatorActor: 'Cluster Backup Exporter',
        latencyMs: 18,
        cliTrace: incomingBackup.restoreCliCommands[0] ?? 'hsm-vault ingest --verify-pending',
        outcome: 'SUCCESS',
        details: `Ingested newly exported encrypted archive ${incomingBackup.backupId} (${incomingBackup.scopeLabel}) into Backup Vault Viewer.`,
      },
      ...prev,
    ]);
    setVaultNotice(`Ingested encrypted archive ${incomingBackup.backupId} into the HSM Backup Vault.`);
  }, [incomingBackup]);

  const selectedArchive = useMemo(
    () => archives.find((a) => a.id === selectedArchiveId) || archives[0] || null,
    [archives, selectedArchiveId]
  );

  const activeCheckedShares = selectedArchive
    ? checkedSharesByArchive[selectedArchive.id] || []
    : [];
  const isQuorumMet = activeCheckedShares.length >= 3;

  const appendRecoveryLog = useCallback((entry: Omit<HsmVaultRecoveryLogEntry, 'logId' | 'timestampUtc'>) => {
    const log: HsmVaultRecoveryLogEntry = {
      ...entry,
      logId: `VLT-REC-${new Date().getUTCFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`,
      timestampUtc: new Date().toISOString(),
    };
    setRecoveryLogs((prev) => [log, ...prev].slice(0, 60));
    setExpandedLogId(log.logId);
  }, []);

  const handleToggleCustodianShare = (archiveId: string, shareIndex: number) => {
    setCheckedSharesByArchive((prev) => {
      const current = prev[archiveId] || [];
      const exists = current.includes(shareIndex);
      const next = exists
        ? current.filter((i) => i !== shareIndex)
        : [...current, shareIndex].sort((a, b) => a - b);

      if (!exists && next.length === 3 && selectedArchive) {
        appendRecoveryLog({
          eventType: 'SHAMIR_QUORUM_UNLOCK',
          backupId: selectedArchive.id,
          partitionLabel: `${selectedArchive.packageData.partitionCount}_PARTITIONS`,
          slotId: selectedArchive.packageData.includedPartitions[0]?.slotId ?? '0x0001',
          manifestSha256: selectedArchive.packageData.manifestSha256,
          aesGcmCheck: selectedArchive.verificationState === 'VERIFIED' ? 'PASS' : 'N/A',
          shamirSharesPresented: `3 of 5 (Shares #${next.join(', #')})`,
          operatorActor: 'Quorum Custodian Ceremony',
          latencyMs: 24,
          cliTrace: `hsm-quorum assemble --backup ${selectedArchive.id} --shares ${next.join(',')}`,
          outcome: 'SUCCESS',
          details: `Shamir 3-of-5 recovery quorum satisfied using custodian shares #${next.join(', #')}.`,
        });
      }

      return { ...prev, [archiveId]: next };
    });
  };

  const handleVerifyArchive = async () => {
    if (!selectedArchive) return;
    setIsVerifying(true);
    try {
      const report = await verifyEncryptedHsmBackupPackage(
        selectedArchive.packageData,
        verifyPassphrase
      );

      const nextState: HsmVaultArchiveRecord['verificationState'] =
        !report.manifestDigestMatch
          ? 'TAMPER_DETECTED'
          : report.aesGcmAuthTagValid
            ? 'VERIFIED'
            : 'PENDING';

      setArchives((prev) =>
        prev.map((a) =>
          a.id === selectedArchive.id
            ? { ...a, verificationState: nextState, lastVerification: report }
            : a
        )
      );

      const isTamper = !report.manifestDigestMatch;
      const isPass = report.manifestDigestMatch && report.aesGcmAuthTagValid;

      appendRecoveryLog({
        eventType: isTamper ? 'TAMPER_ALERT' : 'VAULT_INTEGRITY_VERIFY',
        backupId: selectedArchive.id,
        partitionLabel: `${selectedArchive.packageData.partitionCount}_PARTITIONS`,
        slotId: selectedArchive.packageData.includedPartitions[0]?.slotId ?? '0x0001',
        manifestSha256: report.recomputedManifestSha256,
        aesGcmCheck: report.aesGcmAuthTagValid ? 'PASS' : 'FAIL',
        shamirSharesPresented: `${activeCheckedShares.length} of 5 Checked In`,
        operatorActor: 'Web Crypto Verifier (PBKDF2 + AES-256-GCM)',
        latencyMs: report.latencyMs,
        cliTrace: `hsm-vault verify --backup ${selectedArchive.id} --kdf pbkdf2-210k --cipher aes-256-gcm`,
        outcome: isTamper ? 'ALERT' : isPass ? 'SUCCESS' : 'BLOCKED',
        details: isPass
          ? `Cryptographic verification passed: SHA-256 manifest matched and AES-256-GCM authenticated ${report.decryptedPartitionCount} partition key envelopes.`
          : report.errorMessage || 'Cryptographic verification failed.',
      });

      setVaultNotice(
        isPass
          ? `Verified ${selectedArchive.id}: SHA-256 manifest + AES-256-GCM decrypted ${report.decryptedPartitionCount} partition(s) in ${report.latencyMs}ms.`
          : report.errorMessage || 'Verification failed.'
      );
    } finally {
      setIsVerifying(false);
    }
  };

  const handleSimulateTamperTest = async () => {
    if (!selectedArchive) return;
    const cleanBackup = selectedArchive.cleanSnapshot ?? selectedArchive.packageData;
    const originalCipher = cleanBackup.cryptoEnvelope.ciphertextBase64;
    const flippedChar = originalCipher.startsWith('A') ? 'B' : 'A';
    const tamperedPkg: EncryptedHsmBackupPackage = {
      ...cleanBackup,
      cryptoEnvelope: {
        ...cleanBackup.cryptoEnvelope,
        ciphertextBase64: `${flippedChar}${originalCipher.slice(1)}`,
      },
    };

    const report = await verifyEncryptedHsmBackupPackage(tamperedPkg, verifyPassphrase);

    setArchives((prev) =>
      prev.map((a) =>
        a.id === selectedArchive.id
          ? {
              ...a,
              tamperSimulated: true,
              cleanSnapshot: cleanBackup,
              packageData: tamperedPkg,
              verificationState: 'TAMPER_DETECTED',
              lastVerification: report,
            }
          : a
      )
    );

    appendRecoveryLog({
      eventType: 'TAMPER_ALERT',
      backupId: selectedArchive.id,
      partitionLabel: `${tamperedPkg.partitionCount}_PARTITIONS`,
      slotId: tamperedPkg.includedPartitions[0]?.slotId ?? '0x0001',
      manifestSha256: report.recomputedManifestSha256,
      aesGcmCheck: 'FAIL',
      shamirSharesPresented: `${activeCheckedShares.length} of 5`,
      operatorActor: 'Tamper Detection Drill',
      latencyMs: report.latencyMs,
      cliTrace: `hsm-vault audit-tamper --backup ${selectedArchive.id} --bit-flip 0x00`,
      outcome: 'ALERT',
      details:
        '1-byte ciphertext mutation detected immediately by SHA-256 manifest digest mismatch and AES-256-GCM authentication tag failure. Recovery blocked.',
    });

    setVaultNotice(
      `Tamper detected on ${selectedArchive.id}: SHA-256 mismatch & AES-256-GCM tag rejected. Partition recovery locked.`
    );
  };

  const handleRestoreCleanArchive = async () => {
    if (!selectedArchive || !selectedArchive.cleanSnapshot) return;
    const cleanPkg = selectedArchive.cleanSnapshot;
    const report = await verifyEncryptedHsmBackupPackage(cleanPkg, verifyPassphrase);
    setArchives((prev) =>
      prev.map((a) =>
        a.id === selectedArchive.id
          ? {
              ...a,
              tamperSimulated: false,
              cleanSnapshot: undefined,
              packageData: cleanPkg,
              verificationState:
                report.manifestDigestMatch && report.aesGcmAuthTagValid ? 'VERIFIED' : 'PENDING',
              lastVerification: report,
            }
          : a
      )
    );
    setVaultNotice(`Restored clean immutable WORM replica for ${selectedArchive.id}.`);
  };

  const handlePartitionRecoveryAction = (
    partitionLabel: string,
    slotId: string,
    vendor: 'THALES_LUNA_HSM7' | 'NITROKEY_NETHSM',
    mode: 'DRYRUN' | 'EXECUTE'
  ) => {
    if (!selectedArchive) return;
    if (selectedArchive.verificationState !== 'VERIFIED') {
      setVaultNotice('Run cryptographic SHA-256 + AES-256-GCM verification before attempting partition recovery.');
      return;
    }
    if (!isQuorumMet) {
      setVaultNotice('Check in at least 3 of 5 Shamir custodian shares to authorize partition recovery.');
      return;
    }

    const cliCmd =
      vendor === 'THALES_LUNA_HSM7'
        ? `lunacm -c "partition archive restore -backup ${selectedArchive.id}.hsm-backup.json -slot ${slotId} ${mode === 'DRYRUN' ? '-dry-run' : '-commit'} -quorum 3of5"`
        : `nitropy nethsm restore --file ${selectedArchive.id}.hsm-backup.json --namespace ${partitionLabel} ${mode === 'DRYRUN' ? '--dry-run' : '--commit'}`;

    appendRecoveryLog({
      eventType: mode === 'DRYRUN' ? 'PARTITION_RESTORE_DRYRUN' : 'PARTITION_RESTORE_EXECUTED',
      backupId: selectedArchive.id,
      partitionLabel,
      slotId,
      manifestSha256: selectedArchive.packageData.manifestSha256,
      aesGcmCheck: 'PASS',
      shamirSharesPresented: `${activeCheckedShares.length} of 5 (Shares #${activeCheckedShares.join(', #')})`,
      operatorActor: mode === 'DRYRUN' ? 'DR Validation Engine' : 'Authorized Crypto Officer Quorum',
      latencyMs: mode === 'DRYRUN' ? 112 : 278,
      cliTrace: cliCmd,
      outcome: 'SUCCESS',
      details:
        mode === 'DRYRUN'
          ? `Non-destructive restore dry-run verified KCV parity and slot compatibility for ${partitionLabel} (${slotId}).`
          : `Recovered cryptographic partition ${partitionLabel} (${slotId}) from verified AES-256-GCM vault archive ${selectedArchive.id}.`,
    });

    setVaultNotice(
      mode === 'DRYRUN'
        ? `Dry-run passed for ${partitionLabel} (${slotId}) — KCV and quorum verified.`
        : `Executed partition recovery on ${partitionLabel} (${slotId}) from ${selectedArchive.id}.`
    );
  };

  const handleImportBackupFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as EncryptedHsmBackupPackage;
      if (
        parsed.schemaVersion !== 'aegiscore.hsm-backup.v2' ||
        !parsed.cryptoEnvelope ||
        !Array.isArray(parsed.includedPartitions)
      ) {
        setVaultNotice('Unsupported file format: select an AegisCore .hsm-backup.json archive.');
        return;
      }

      const report = await verifyEncryptedHsmBackupPackage(parsed, verifyPassphrase);
      const record: HsmVaultArchiveRecord = {
        id: parsed.backupId,
        storageTier: 'EU_COLD_ESCROW',
        storageLocation: `Imported File (${file.name})`,
        retentionPolicy: 'Operator Uploaded Archive',
        packageData: parsed,
        verificationState: !report.manifestDigestMatch
          ? 'TAMPER_DETECTED'
          : report.aesGcmAuthTagValid
            ? 'VERIFIED'
            : 'PENDING',
        lastVerification: report,
      };

      setArchives((prev) => [record, ...prev.filter((a) => a.id !== parsed.backupId)]);
      setSelectedArchiveId(parsed.backupId);
      appendRecoveryLog({
        eventType: 'ARCHIVE_INGESTED',
        backupId: parsed.backupId,
        partitionLabel: `${parsed.partitionCount}_PARTITIONS_IMPORT`,
        slotId: parsed.includedPartitions[0]?.slotId ?? '0x0001',
        manifestSha256: parsed.manifestSha256,
        aesGcmCheck: report.aesGcmAuthTagValid ? 'PASS' : 'FAIL',
        shamirSharesPresented: '0 of 5',
        operatorActor: 'Operator File Upload',
        latencyMs: report.latencyMs,
        cliTrace: `hsm-vault import --file ${file.name} --verify`,
        outcome: report.manifestDigestMatch ? 'SUCCESS' : 'ALERT',
        details: `Imported ${file.name} (${parsed.partitionCount} partition(s)). Manifest SHA-256 ${report.manifestDigestMatch ? 'matched' : 'MISMATCH'}.`,
      });
      setVaultNotice(`Imported and inspected ${file.name} (${parsed.backupId}).`);
    } catch {
      setVaultNotice('Failed to parse backup file: invalid JSON syntax.');
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleCopy = (key: string, text: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(text);
    }
    setCopiedId(key);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const filteredRecoveryLogs = useMemo(() => {
    const q = logSearch.trim().toLowerCase();
    return recoveryLogs.filter((l) => {
      if (logFilter !== 'ALL' && l.eventType !== logFilter) return false;
      if (!q) return true;
      return (
        l.logId.toLowerCase().includes(q) ||
        l.backupId.toLowerCase().includes(q) ||
        l.partitionLabel.toLowerCase().includes(q) ||
        l.manifestSha256.toLowerCase().includes(q) ||
        l.details.toLowerCase().includes(q)
      );
    });
  }, [recoveryLogs, logFilter, logSearch]);

  const vaultMetrics = useMemo(() => {
    const verifiedArchives = archives.filter((a) => a.verificationState === 'VERIFIED').length;
    const totalPartitions = archives.reduce(
      (sum, a) => sum + a.packageData.partitionCount,
      0
    );
    const verifiedPartitions = archives.reduce(
      (sum, a) =>
        sum +
        (a.lastVerification?.partitionResults.filter((p) => p.status === 'VERIFIED').length || 0),
      0
    );
    const tamperAlerts = recoveryLogs.filter((l) => l.eventType === 'TAMPER_ALERT').length;
    return { verifiedArchives, totalPartitions, verifiedPartitions, tamperAlerts };
  }, [archives, recoveryLogs]);

  return (
    <section
      aria-label="Encrypted HSM Backup Vault Viewer with Cryptographic Partition Verification and Recovery Logs"
      className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Header Bar */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono">
            <span className="text-emerald-300 font-semibold">Encrypted HSM Backup Vault</span>
            <span aria-hidden="true">·</span>
            <span>AES-256-GCM + PBKDF2-210k + SHA-256 Manifest</span>
            <span aria-hidden="true">·</span>
            <span>Shamir 3-of-5 Recovery Custody</span>
          </div>
          <h2 className="text-lg font-semibold text-slate-100 tracking-tight">
            Encrypted HSM Backup Vault Viewer &amp; Partition Recovery Console
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Inspect sealed Thales Luna HSM-7 and Nitrokey NetHSM backup archives, verify SHA-256
            manifests and AES-256-GCM authentication tags in-browser, assemble 3-of-5 Shamir quorum
            shares, and audit cryptographic partition recovery events.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,.hsm-backup.json"
            onChange={(e) => void handleImportBackupFile(e)}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="px-3.5 py-2 text-xs font-medium rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 transition-colors flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5 text-cyan-400" />
            <span>Import Backup (.json)</span>
          </button>
          {selectedArchive && (
            <button
              type="button"
              onClick={() =>
                downloadFile(
                  `${selectedArchive.id.toLowerCase()}.hsm-backup.json`,
                  JSON.stringify(selectedArchive.packageData, null, 2),
                  'application/json'
                )
              }
              className="px-3.5 py-2 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-500 text-slate-950 transition-colors flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download Selected Archive</span>
            </button>
          )}
        </div>
      </div>

      {/* Vault Notification Bar */}
      {vaultNotice && (
        <div className="px-5 py-2.5 bg-slate-900/90 border-b border-slate-800 flex items-center justify-between gap-3 text-xs font-mono text-emerald-200">
          <div className="flex items-center gap-2 min-w-0">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span className="truncate">{vaultNotice}</span>
          </div>
          <button
            type="button"
            onClick={() => setVaultNotice(null)}
            className="text-slate-400 hover:text-slate-200 whitespace-nowrap cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Vault KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 divide-y md:divide-y-0 md:divide-x divide-slate-800 border-b border-slate-800 bg-slate-900/40">
        <div className="px-5 py-3.5">
          <div className="text-xs text-slate-400">Encrypted Archives</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-slate-100">
            {archives.length} Vaulted
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            WORM + Air-Gap + Cold Escrow
          </div>
        </div>
        <div className="px-5 py-3.5">
          <div className="text-xs text-slate-400">Verified Archives</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-emerald-400">
            {vaultMetrics.verifiedArchives}/{archives.length} Passed
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            SHA-256 &amp; AES-GCM Tag OK
          </div>
        </div>
        <div className="px-5 py-3.5">
          <div className="text-xs text-slate-400">Verified Partitions</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-cyan-300">
            {vaultMetrics.verifiedPartitions}/{vaultMetrics.totalPartitions} Slots
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            KCV parity validated
          </div>
        </div>
        <div className="px-5 py-3.5">
          <div className="text-xs text-slate-400">Active Quorum Check-In</div>
          <div
            className={`mt-1 text-lg font-semibold font-mono tabular-nums ${
              isQuorumMet ? 'text-emerald-400' : 'text-amber-400'
            }`}
          >
            {activeCheckedShares.length}/5 Shares
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            {isQuorumMet ? '3-of-5 recovery unlocked' : 'Requires >= 3 custodian shares'}
          </div>
        </div>
        <div className="px-5 py-3.5 col-span-2 md:col-span-1">
          <div className="text-xs text-slate-400">Recovery &amp; Audit Logs</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-slate-100">
            {recoveryLogs.length} Events
          </div>
          <div className="text-[11px] text-slate-500 font-mono tabular-nums">
            {vaultMetrics.tamperAlerts} tamper alert(s) logged
          </div>
        </div>
      </div>

      {/* Main Split Workspace: Vault Archive List + Cryptographic Partition Verifier */}
      <div className="grid grid-cols-1 xl:grid-cols-12 divide-y xl:divide-y-0 xl:divide-x divide-slate-800 border-b border-slate-800">
        {/* Left Column: Encrypted Vault Archive Inventory */}
        <div className="xl:col-span-4 p-4 space-y-3 bg-slate-900/20">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">Vault Archive Inventory</h3>
            <span className="text-[11px] font-mono text-slate-500 tabular-nums">
              {archives.length} sealed
            </span>
          </div>

          {isInitializingVault ? (
            <div className="space-y-2.5">
              {[0, 1, 2].map((idx) => (
                <div
                  key={idx}
                  className="h-24 rounded-lg bg-slate-900/60 border border-slate-800 animate-pulse"
                />
              ))}
            </div>
          ) : (
            <div className="space-y-2">
              {archives.map((arch) => {
                const isSelected = selectedArchive?.id === arch.id;
                const stateColor =
                  arch.verificationState === 'VERIFIED'
                    ? 'text-emerald-400'
                    : arch.verificationState === 'TAMPER_DETECTED'
                      ? 'text-red-400'
                      : 'text-amber-400';
                const stateLabel =
                  arch.verificationState === 'VERIFIED'
                    ? 'Verified'
                    : arch.verificationState === 'TAMPER_DETECTED'
                      ? 'Tamper Detected'
                      : 'Pending Verify';

                return (
                  <button
                    key={arch.id}
                    type="button"
                    onClick={() => setSelectedArchiveId(arch.id)}
                    className={`w-full text-left p-3.5 rounded-lg border transition-colors cursor-pointer space-y-1.5 ${
                      isSelected
                        ? 'bg-slate-900 border-cyan-500/70'
                        : 'bg-slate-950/70 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs font-mono">
                      <span className="font-semibold text-slate-100 truncate">{arch.id}</span>
                      <span className={`font-semibold whitespace-nowrap ${stateColor}`}>
                        {stateLabel}
                      </span>
                    </div>
                    <div className="text-xs text-slate-300 font-medium truncate">
                      {arch.packageData.scopeLabel}
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 flex flex-wrap items-center gap-1.5">
                      <span>{STORAGE_TIER_LABELS[arch.storageTier]}</span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">
                        {arch.packageData.partitionCount} partitions
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>{arch.packageData.cryptoEnvelope.cipher}</span>
                    </div>
                    <div className="text-[11px] text-slate-500 truncate">
                      {arch.storageLocation}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Right Column: Selected Archive Cryptographic Verifier & Partition Recovery */}
        <div className="xl:col-span-8 p-5 space-y-5">
          {!selectedArchive ? (
            <div className="py-12 text-center text-xs text-slate-400">
              <Archive className="w-6 h-6 text-slate-500 mx-auto mb-2" />
              <p>Select or import an encrypted HSM backup archive to begin verification.</p>
            </div>
          ) : (
            <>
              {/* Verification Controls Bar */}
              <div className="space-y-3 pb-4 border-b border-slate-800">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                      <span className="text-cyan-300 font-semibold">{selectedArchive.id}</span>
                      <span aria-hidden="true">·</span>
                      <span>{selectedArchive.packageData.custodianTag}</span>
                      <span aria-hidden="true">·</span>
                      <span>{selectedArchive.retentionPolicy}</span>
                    </div>
                    <h3 className="mt-1 text-base font-semibold text-slate-100">
                      {selectedArchive.packageData.scopeLabel}
                    </h3>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {selectedArchive.tamperSimulated ? (
                      <button
                        type="button"
                        onClick={() => void handleRestoreCleanArchive()}
                        className="px-3 py-1.5 rounded-lg bg-emerald-950/70 hover:bg-emerald-900 border border-emerald-700 text-emerald-200 text-xs font-medium flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        <span>Restore Clean Replica</span>
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => void handleSimulateTamperTest()}
                        className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-red-900/70 text-red-300 text-xs font-medium flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                      >
                        <AlertTriangle className="w-3.5 h-3.5 text-red-400" />
                        <span>Simulate Tamper Test</span>
                      </button>
                    )}
                  </div>
                </div>

                {/* Passphrase + Verify Trigger */}
                <div className="flex flex-col sm:flex-row items-stretch sm:items-end gap-3">
                  <label className="flex-1 flex flex-col gap-1 text-xs">
                    <span className="text-slate-400 font-medium">
                      Envelope Unwrap Passphrase (PBKDF2-HMAC-SHA256 · 210,000 iterations)
                    </span>
                    <input
                      type="password"
                      value={verifyPassphrase}
                      onChange={(e) => setVerifyPassphrase(e.target.value)}
                      placeholder="Enter ceremony wrapping passphrase"
                      className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
                    />
                  </label>
                  <button
                    type="button"
                    disabled={isVerifying}
                    onClick={() => void handleVerifyArchive()}
                    className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-slate-950 text-xs font-semibold transition-colors flex items-center justify-center gap-1.5 whitespace-nowrap cursor-pointer"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${isVerifying ? 'animate-spin' : ''}`} />
                    <span>
                      {isVerifying
                        ? 'Verifying Envelope...'
                        : 'Verify SHA-256 & Decrypt AES-GCM'}
                    </span>
                  </button>
                </div>

                {/* Cryptographic Envelope Proof Summary */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-[11px] font-mono pt-1">
                  <div className="p-2.5 rounded-lg bg-slate-900/70 border border-slate-800">
                    <div className="text-slate-500">Manifest SHA-256</div>
                    <div
                      className={`mt-0.5 truncate ${
                        selectedArchive.lastVerification?.manifestDigestMatch === false
                          ? 'text-red-400 font-semibold'
                          : 'text-cyan-300'
                      }`}
                      title={selectedArchive.packageData.manifestSha256}
                    >
                      {selectedArchive.packageData.manifestSha256}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-900/70 border border-slate-800">
                    <div className="text-slate-500">AES-256-GCM Auth Tag</div>
                    <div
                      className={`mt-0.5 font-semibold ${
                        selectedArchive.lastVerification?.aesGcmAuthTagValid
                          ? 'text-emerald-400'
                          : selectedArchive.lastVerification
                            ? 'text-red-400'
                            : 'text-amber-400'
                      }`}
                    >
                      {selectedArchive.lastVerification?.aesGcmAuthTagValid
                        ? `AUTHENTICATED (${selectedArchive.lastVerification.latencyMs} ms)`
                        : selectedArchive.lastVerification
                          ? 'REJECTED / INVALID'
                          : 'AWAITING VERIFICATION'}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-900/70 border border-slate-800">
                    <div className="text-slate-500">Ciphertext Envelope</div>
                    <div className="mt-0.5 text-slate-200 tabular-nums truncate">
                      {selectedArchive.packageData.cryptoEnvelope.plaintextByteLength} B · IV{' '}
                      {selectedArchive.packageData.cryptoEnvelope.ivHex.slice(0, 12)}…
                    </div>
                  </div>
                </div>

                {selectedArchive.lastVerification?.errorMessage && (
                  <div className="p-3 rounded-lg bg-red-950/60 border border-red-800/80 text-xs text-red-200 flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
                    <span>{selectedArchive.lastVerification.errorMessage}</span>
                  </div>
                )}
              </div>

              {/* Shamir 3-of-5 Custodian Share Commitments Check-In */}
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h4 className="text-xs font-semibold text-slate-100">
                      Shamir 3-of-5 Recovery Quorum Check-In
                    </h4>
                    <p className="text-[11px] text-slate-400">
                      Select at least 3 verified custodian share commitments to unlock partition recovery actions.
                    </p>
                  </div>
                  <span
                    className={`text-xs font-mono font-semibold tabular-nums ${
                      isQuorumMet ? 'text-emerald-400' : 'text-amber-400'
                    }`}
                  >
                    {activeCheckedShares.length} / 5 Shares Present {isQuorumMet ? '(Quorum Met)' : ''}
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
                  {selectedArchive.packageData.shamirRecoveryQuorum.shareCommitments.map(
                    (share) => {
                      const checked = activeCheckedShares.includes(share.shareIndex);
                      return (
                        <button
                          key={share.shareIndex}
                          type="button"
                          onClick={() =>
                            handleToggleCustodianShare(selectedArchive.id, share.shareIndex)
                          }
                          className={`p-2.5 rounded-lg border text-left transition-colors cursor-pointer ${
                            checked
                              ? 'bg-emerald-950/40 border-emerald-700/80 text-emerald-200'
                              : 'bg-slate-900/50 border-slate-800 text-slate-400 hover:border-slate-700'
                          }`}
                        >
                          <div className="flex items-center justify-between text-[11px] font-mono">
                            <span className="font-semibold">Share #{share.shareIndex}</span>
                            {checked ? (
                              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                            ) : (
                              <Lock className="w-3 h-3 text-slate-500" />
                            )}
                          </div>
                          <div className="mt-1 text-[10px] leading-snug text-slate-300 truncate" title={share.custodianRole}>
                            {share.custodianRole}
                          </div>
                          <div className="mt-1 text-[10px] font-mono text-slate-500 truncate">
                            {share.commitmentSha256.slice(0, 12)}…
                          </div>
                        </button>
                      );
                    }
                  )}
                </div>
              </div>

              {/* Per-Partition Cryptographic Verification & Recovery Table */}
              <div className="space-y-2.5">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-semibold text-slate-100">
                    Cryptographic Partition Verification Matrix
                  </h4>
                  <span className="text-[11px] font-mono text-slate-500">
                    {selectedArchive.packageData.partitionCount} encrypted slot(s)
                  </span>
                </div>

                <div className="border border-slate-800 rounded-lg overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 bg-slate-900/70 text-slate-400 font-medium">
                        <th className="py-2.5 px-3">Partition &amp; Slot</th>
                        <th className="py-2.5 px-3">Mechanism &amp; Epoch</th>
                        <th className="py-2.5 px-3">Decrypted KCV</th>
                        <th className="py-2.5 px-3">Integrity</th>
                        <th className="py-2.5 px-3 text-right">Recovery Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80 font-mono">
                      {selectedArchive.packageData.includedPartitions.map((part) => {
                        const verifiedRow = selectedArchive.lastVerification?.partitionResults.find(
                          (r) => r.nodeId === part.nodeId
                        );
                        const status = verifiedRow?.status || 'LOCKED';
                        const canRecover =
                          selectedArchive.verificationState === 'VERIFIED' && isQuorumMet;

                        return (
                          <tr key={part.nodeId} className="hover:bg-slate-900/40">
                            <td className="py-2.5 px-3">
                              <div className="text-slate-100 font-semibold">
                                {part.partitionLabel}
                              </div>
                              <div className="text-[11px] text-slate-500">
                                {part.vendor === 'THALES_LUNA_HSM7'
                                  ? 'Thales Luna HSM-7'
                                  : 'Nitrokey NetHSM'}{' '}
                                · Slot {part.slotId}
                              </div>
                            </td>
                            <td className="py-2.5 px-3">
                              <div className="text-slate-200">
                                {MECHANISM_LABELS[part.mechanism]}
                              </div>
                              <div className="text-[11px] text-cyan-300 tabular-nums">
                                Epoch v{part.keyEpoch}
                              </div>
                            </td>
                            <td className="py-2.5 px-3 tabular-nums">
                              {verifiedRow && verifiedRow.status === 'VERIFIED' ? (
                                <span className="text-emerald-300 font-semibold">
                                  0x{verifiedRow.kcvHex} ({verifiedRow.wrappedKeyBytes}B)
                                </span>
                              ) : (
                                <span className="text-slate-500">Encrypted / Sealed</span>
                              )}
                            </td>
                            <td className="py-2.5 px-3">
                              <span
                                className={`font-semibold ${
                                  status === 'VERIFIED'
                                    ? 'text-emerald-400'
                                    : status === 'TAMPERED'
                                      ? 'text-red-400'
                                      : 'text-amber-400'
                                }`}
                              >
                                {status === 'VERIFIED'
                                  ? 'SHA-256 & GCM OK'
                                  : status === 'TAMPERED'
                                    ? 'TAMPERED'
                                    : 'UNVERIFIED'}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-right">
                              <div className="inline-flex items-center justify-end gap-1.5">
                                <button
                                  type="button"
                                  disabled={!canRecover}
                                  onClick={() =>
                                    handlePartitionRecoveryAction(
                                      part.partitionLabel,
                                      part.slotId,
                                      part.vendor,
                                      'DRYRUN'
                                    )
                                  }
                                  className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 disabled:opacity-40 border border-slate-700 text-slate-200 text-[11px] whitespace-nowrap cursor-pointer disabled:cursor-not-allowed"
                                >
                                  Dry-Run
                                </button>
                                <button
                                  type="button"
                                  disabled={!canRecover}
                                  onClick={() =>
                                    handlePartitionRecoveryAction(
                                      part.partitionLabel,
                                      part.slotId,
                                      part.vendor,
                                      'EXECUTE'
                                    )
                                  }
                                  className="px-2 py-1 rounded bg-emerald-950/70 hover:bg-emerald-900 disabled:opacity-40 border border-emerald-700/80 text-emerald-200 text-[11px] font-semibold flex items-center gap-1 whitespace-nowrap cursor-pointer disabled:cursor-not-allowed"
                                >
                                  <KeyRound className="w-3 h-3" />
                                  <span>Recover</span>
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Cryptographic Verification & Recovery Logs */}
      <div className="p-5 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Cryptographic Verification &amp; Partition Recovery Logs
            </h3>
            <p className="text-xs text-slate-400">
              Auditable trail of every SHA-256 manifest verification, AES-256-GCM decryption check,
              Shamir quorum assembly, dry-run validation, tamper detection, and partition recovery.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={logSearch}
                onChange={(e) => setLogSearch(e.target.value)}
                placeholder="Search backup ID, partition, SHA-256..."
                aria-label="Search HSM backup vault recovery logs"
                className="bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-56"
              />
            </div>

            <select
              value={logFilter}
              onChange={(e) => setLogFilter(e.target.value as 'ALL' | HsmVaultRecoveryEventType)}
              aria-label="Filter HSM backup recovery log type"
              className="bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Recovery Events</option>
              <option value="VAULT_INTEGRITY_VERIFY">Integrity Verification</option>
              <option value="SHAMIR_QUORUM_UNLOCK">Shamir Quorum Unlock</option>
              <option value="PARTITION_RESTORE_DRYRUN">Restore Dry-Run</option>
              <option value="PARTITION_RESTORE_EXECUTED">Recovery Executed</option>
              <option value="ARCHIVE_INGESTED">Archive Ingested</option>
              <option value="TAMPER_ALERT">Tamper Alert</option>
            </select>

            <button
              type="button"
              onClick={() =>
                downloadFile(
                  `hsm-vault-recovery-logs-${new Date().toISOString().slice(0, 10)}.json`,
                  JSON.stringify(filteredRecoveryLogs, null, 2),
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
                downloadFile(
                  `hsm-vault-recovery-logs-${new Date().toISOString().slice(0, 10)}.csv`,
                  formatVaultRecoveryLogsCsv(filteredRecoveryLogs),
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

        <div className="border border-slate-800 rounded-lg overflow-hidden">
          <div className={`overflow-x-auto ${compact ? 'max-h-[300px] overflow-y-auto' : ''}`}>
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/70 text-slate-400 font-medium">
                  <th className="py-2.5 px-3 w-8"></th>
                  <th className="py-2.5 px-3">Timestamp (UTC)</th>
                  <th className="py-2.5 px-3">Event Type</th>
                  <th className="py-2.5 px-3">Archive &amp; Partition</th>
                  <th className="py-2.5 px-3">AES-GCM / Quorum</th>
                  <th className="py-2.5 px-3 text-right">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 font-mono">
                {filteredRecoveryLogs.map((log) => {
                  const isExpanded = expandedLogId === log.logId;
                  const outcomeColor =
                    log.outcome === 'SUCCESS'
                      ? 'text-emerald-400'
                      : log.outcome === 'ALERT'
                        ? 'text-red-400'
                        : 'text-amber-400';

                  return (
                    <React.Fragment key={log.logId}>
                      <tr
                        onClick={() => setExpandedLogId(isExpanded ? null : log.logId)}
                        className="hover:bg-slate-900/60 transition-colors cursor-pointer"
                      >
                        <td className="py-2.5 px-3 text-slate-500">
                          {isExpanded ? (
                            <ChevronDown className="w-3.5 h-3.5" />
                          ) : (
                            <ChevronRight className="w-3.5 h-3.5" />
                          )}
                        </td>
                        <td className="py-2.5 px-3 text-slate-300 tabular-nums whitespace-nowrap">
                          {log.timestampUtc.replace('T', ' ').slice(0, 19)}
                        </td>
                        <td className="py-2.5 px-3 text-cyan-300 font-semibold">
                          {log.eventType.replace(/_/g, ' ')}
                        </td>
                        <td className="py-2.5 px-3 text-slate-200">
                          {log.backupId}{' '}
                          <span className="text-slate-500">
                            · {log.partitionLabel} ({log.slotId})
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-slate-300">
                          <span
                            className={
                              log.aesGcmCheck === 'PASS'
                                ? 'text-emerald-400'
                                : log.aesGcmCheck === 'FAIL'
                                  ? 'text-red-400'
                                  : 'text-slate-400'
                            }
                          >
                            GCM {log.aesGcmCheck}
                          </span>
                          <span className="text-slate-600 mx-1.5" aria-hidden="true">·</span>
                          <span className="text-slate-400 font-sans">
                            {log.shamirSharesPresented}
                          </span>
                        </td>
                        <td className={`py-2.5 px-3 text-right font-semibold ${outcomeColor}`}>
                          {log.outcome}
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className="bg-slate-900/40">
                          <td colSpan={6} className="px-6 py-3 text-[11px] space-y-2">
                            <div className="text-slate-300 font-sans">{log.details}</div>
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-slate-400">
                              <div>
                                Log ID: <span className="text-slate-200">{log.logId}</span> · Actor:{' '}
                                <span className="text-slate-200">{log.operatorActor}</span> · Latency:{' '}
                                <span className="text-slate-200 tabular-nums">{log.latencyMs} ms</span>
                              </div>
                              <div className="truncate" title={log.manifestSha256}>
                                Manifest SHA-256:{' '}
                                <span className="text-cyan-300">{log.manifestSha256}</span>
                              </div>
                            </div>
                            <div className="flex items-center justify-between gap-2 bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-300">
                              <code className="truncate">{log.cliTrace}</code>
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleCopy(log.logId, log.cliTrace);
                                }}
                                className="px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 shrink-0 cursor-pointer flex items-center gap-1"
                              >
                                {copiedId === log.logId ? (
                                  <Check className="w-3 h-3 text-emerald-400" />
                                ) : (
                                  <Copy className="w-3 h-3" />
                                )}
                                <span>{copiedId === log.logId ? 'Copied' : 'Copy CLI'}</span>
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
      </div>
    </section>
  );
};

export default HsmBackupVaultViewer;
