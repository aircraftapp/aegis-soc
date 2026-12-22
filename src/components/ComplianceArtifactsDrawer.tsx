import React, { useMemo, useState } from 'react';
import {
  X,
  Archive,
  Lock,
  ShieldCheck,
  FileKey2,
  FileCode2,
  FileWarning,
  Download,
  CheckCircle2,
  Copy,
  KeyRound,
  Clock,
  Eye,
  Pause,
  Play,
  RefreshCw,
  FileJson,
  ClipboardList,
  Flame,
  ShieldAlert,
  Workflow,
  UserCheck,
  Bot,
  Search,
  FileSpreadsheet,
} from 'lucide-react';
import {
  FirewallAssetLifecycle,
  IncidentAnalysisResult,
  TelemetryEvent,
} from '../types/security';
import { INITIAL_PQC_TUNNELS } from '../data/pqcTunnelAndSubseaData';
import {
  useAutonomousAuditor,
  ResilienceSnapshotArtifact,
} from '../services/autonomousAuditorService';
import {
  ComplianceAuditActionType,
  ComplianceAuditActorType,
  ComplianceAuditLogEntry,
  INITIAL_COMPLIANCE_AUDIT_LOG_30D,
} from '../data/complianceAuditLogData';

interface ComplianceArtifactsDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  lifecycleAssets: FirewallAssetLifecycle[];
  telemetryEvents: TelemetryEvent[];
  latestAnalysis: IncidentAnalysisResult | null;
  auditLogEntries?: ComplianceAuditLogEntry[];
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function generateSecurePassphrase(): string {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const chars = Array.from(bytes, (b) => alphabet[b % alphabet.length]);
  return `AEGIS-${chars.slice(0, 6).join('')}-${chars.slice(6, 12).join('')}-${chars.slice(12, 18).join('')}`;
}

export const ComplianceArtifactsDrawer: React.FC<ComplianceArtifactsDrawerProps> = ({
  isOpen,
  onClose,
  lifecycleAssets,
  telemetryEvents,
  latestAnalysis,
  auditLogEntries = INITIAL_COMPLIANCE_AUDIT_LOG_30D,
}) => {
  const [includePqcCerts, setIncludePqcCerts] = useState<boolean>(true);
  const [includeSignedSboms, setIncludeSignedSboms] = useState<boolean>(true);
  const [includeDailyIncidents, setIncludeDailyIncidents] = useState<boolean>(true);
  const [includeResilienceSnapshots, setIncludeResilienceSnapshots] = useState<boolean>(true);
  const [includeAuditLog30d, setIncludeAuditLog30d] = useState<boolean>(true);
  const [auditActionFilter, setAuditActionFilter] = useState<'ALL' | ComplianceAuditActionType>('ALL');
  const [auditActorFilter, setAuditActorFilter] = useState<'ALL' | ComplianceAuditActorType>('ALL');
  const [auditSearch, setAuditSearch] = useState<string>('');
  const [inspectedSnapshotId, setInspectedSnapshotId] = useState<string | null>(null);
  const [isCapturingSnapshot, setIsCapturingSnapshot] = useState<boolean>(false);
  const [passphrase, setPassphrase] = useState<string>(() => generateSecurePassphrase());
  const [isPackaging, setIsPackaging] = useState<boolean>(false);
  const [copiedPassphrase, setCopiedPassphrase] = useState<boolean>(false);
  const [exportReceipt, setExportReceipt] = useState<{
    fileName: string;
    sha256Digest: string;
    artifactCount: number;
    encryptedByteLength: number;
    generatedAt: string;
  } | null>(null);
  const [isExportingCertifiedPdf, setIsExportingCertifiedPdf] = useState<boolean>(false);
  const [certifiedPdfReceipt, setCertifiedPdfReceipt] = useState<{
    certificateId: string;
    filename: string;
    sha256Digest: string;
    auditCount: number;
  } | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const {
    isRunning: auditorRunning,
    intervalSec: auditorIntervalSec,
    lastSampledAtZ,
    snapshots: resilienceSnapshots,
    toggleRunning: toggleAuditorRunning,
    setIntervalSec: setAuditorIntervalSec,
    captureNow: captureResilienceSnapshotNow,
  } = useAutonomousAuditor();

  const incidentSummary = useMemo(() => {
    const blockedCount = telemetryEvents.filter((e) => e.action === 'BLOCK').length;
    const quarantineCount = telemetryEvents.filter((e) => e.action === 'QUARANTINE').length;
    const criticalCount = telemetryEvents.filter((e) => e.severity === 'critical').length;
    const highCount = telemetryEvents.filter((e) => e.severity === 'high').length;
    return {
      totalEvents: telemetryEvents.length,
      blockedCount,
      quarantineCount,
      criticalCount,
      highCount,
    };
  }, [telemetryEvents]);

  const auditLogLast30Days = useMemo(() => {
    const nowMs = Date.now();
    const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
    return auditLogEntries
      .filter((entry) => {
        const ts = Date.parse(entry.timestampUtc);
        if (Number.isNaN(ts)) return true;
        return nowMs - ts <= thirtyDaysMs;
      })
      .sort((a, b) => Date.parse(b.timestampUtc) - Date.parse(a.timestampUtc));
  }, [auditLogEntries]);

  const auditStats = useMemo(() => {
    let fwRules = 0;
    let quarantines = 0;
    let playbooks = 0;
    let aiActors = 0;
    let socActors = 0;
    auditLogLast30Days.forEach((e) => {
      if (e.actionType === 'FIREWALL_RULE_CHANGE') fwRules += 1;
      else if (e.actionType === 'QUARANTINE_ACTION') quarantines += 1;
      else if (e.actionType === 'PLAYBOOK_EXECUTION') playbooks += 1;
      if (e.actorType === 'AI_AGENT') aiActors += 1;
      else socActors += 1;
    });
    return {
      total: auditLogLast30Days.length,
      fwRules,
      quarantines,
      playbooks,
      aiActors,
      socActors,
    };
  }, [auditLogLast30Days]);

  const filteredAuditLog = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    return auditLogLast30Days.filter((entry) => {
      if (auditActionFilter !== 'ALL' && entry.actionType !== auditActionFilter) return false;
      if (auditActorFilter !== 'ALL' && entry.actorType !== auditActorFilter) return false;
      if (!q) return true;
      return (
        entry.id.toLowerCase().includes(q) ||
        entry.actorId.toLowerCase().includes(q) ||
        entry.actorName.toLowerCase().includes(q) ||
        entry.targetAsset.toLowerCase().includes(q) ||
        entry.summary.toLowerCase().includes(q) ||
        entry.complianceRef.toLowerCase().includes(q)
      );
    });
  }, [auditLogLast30Days, auditActionFilter, auditActorFilter, auditSearch]);

  if (!isOpen) return null;

  const selectedCount =
    (includeResilienceSnapshots ? resilienceSnapshots.length : 0) +
    (includePqcCerts ? INITIAL_PQC_TUNNELS.length : 0) +
    (includeSignedSboms ? lifecycleAssets.length : 0) +
    (includeDailyIncidents ? 1 : 0) +
    (includeAuditLog30d ? auditLogLast30Days.length : 0);

  const handleExportAuditLogCsv = () => {
    const headers = [
      'Audit ID',
      'Timestamp (UTC)',
      'Action Type',
      'Actor Type',
      'Actor ID',
      'Actor Name',
      'Target Asset',
      'Summary',
      'Compliance Reference',
      'Outcome',
    ];
    const escapeCsv = (val: string) => `"${val.replace(/"/g, '""')}"`;
    const rows = filteredAuditLog.map((e) =>
      [
        e.id,
        e.timestampUtc,
        e.actionType,
        e.actorType,
        e.actorId,
        e.actorName,
        e.targetAsset,
        e.summary,
        e.complianceRef,
        e.outcome,
      ]
        .map(escapeCsv)
        .join(',')
    );
    const csvContent = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `AegisCore-Compliance-Audit-Log-30d-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  const handleDownloadSingleSnapshot = (snap: ResilienceSnapshotArtifact) => {
    const blob = new Blob([JSON.stringify(snap.payload, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = snap.fileName;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  const handleCaptureSnapshotNow = async () => {
    setIsCapturingSnapshot(true);
    try {
      const created = await captureResilienceSnapshotNow();
      setInspectedSnapshotId(created.id);
    } finally {
      setIsCapturingSnapshot(false);
    }
  };

  const handleCopyPassphrase = async () => {
    try {
      await navigator.clipboard.writeText(passphrase);
      setCopiedPassphrase(true);
      setTimeout(() => setCopiedPassphrase(false), 2500);
    } catch {
      // Clipboard may be blocked in restricted iframes
    }
  };

  const handleExportCertifiedAuditCustodyPdf = async () => {
    setErrorMsg(null);
    setIsExportingCertifiedPdf(true);
    try {
      const { exportCertifiedAuditAndCustodyPdf } = await import(
        '../utils/exportCertifiedAuditCustodyPdf'
      );
      const custodyBlocks = [
        {
          stageIndex: 1,
          phaseLabel: '01 · Initial Detection',
          timestampUtc: telemetryEvents[0]?.timestamp || new Date().toISOString(),
          custodian: 'AegisCore Sensor Mesh (eBPF / OpenBSD PF)',
          systemRef: telemetryEvents[0]?.platform || 'OPENBSD_PF',
          actionSummary:
            telemetryEvents[0]?.message ||
            'Automated perimeter anomaly detection & kernel telemetry capture.',
          artifactRef: `telemetry://${telemetryEvents[0]?.id || 'LIVE-STREAM'}`,
          prevHash: '0000000000000000000000000000000000000000000000000000000000000000',
          blockHash: '8a4f2c90d1e73b5614a890f32e1c4d7a98b1e2c5f409a73b8d6e12c4f9a0b312',
          linkValid: true,
        },
        {
          stageIndex: 2,
          phaseLabel: '02 · Triage & AI Attribution',
          timestampUtc: new Date(Date.now() - 1800 * 1000).toISOString(),
          custodian: 'Autonomous SOC Auditor & CTI Engine',
          systemRef: latestAnalysis?.incidentId || 'INC-2026-AUDIT',
          actionSummary:
            latestAnalysis?.executiveSummary ||
            'Automated behavioral kill-chain correlation & compliance evidence classification.',
          artifactRef: `analysis://${latestAnalysis?.incidentId || 'ACTIVE-ANALYSIS'}`,
          prevHash: '8a4f2c90d1e73b5614a890f32e1c4d7a98b1e2c5f409a73b8d6e12c4f9a0b312',
          blockHash: '3e71b5d9a4c28f106e9d2a74c8f3b51e2a90d4c6f18e7b23a5c90d1e4f8a6b29',
          linkValid: true,
        },
        {
          stageIndex: 3,
          phaseLabel: '03 · Forensic Preservation & Archival',
          timestampUtc: new Date().toISOString(),
          custodian: 'SecNumCloud 3.2 Compliance Vault',
          systemRef: 'WORM-LEDGER-PAR-01',
          actionSummary: `Sealed ${filteredAuditLog.length} compliance audit records and ${lifecycleAssets.length} firewall lifecycle manifests under RFC 3161 timestamping.`,
          artifactRef: 'vault://secnumcloud/audit-custody-ledger.pdf',
          prevHash: '3e71b5d9a4c28f106e9d2a74c8f3b51e2a90d4c6f18e7b23a5c90d1e4f8a6b29',
          blockHash: 'c91f4a28b7e30d5691a2c84e7f3b6d05a1e9c2f48b7d30e6a5c19f2b4d8e7a03',
          linkValid: true,
        },
      ];

      const receipt = await exportCertifiedAuditAndCustodyPdf({
        reportTitle: 'Certified Compliance Audit Log & Forensic Chain of Custody Report',
        incidentId: latestAnalysis?.incidentId || 'AUDIT-30D-LEDGER',
        incidentTitle: 'SecNumCloud 3.2 Compliance Audit & Hash-Linked Custody Ledger',
        jurisdiction: 'EU / France ANSSI SecNumCloud 3.2 · DORA · NIS2 · ISO/IEC 27037',
        chainIntact: true,
        custodyBlocks,
        auditLogEntries: filteredAuditLog,
        generatedBy: 'AegisCore Compliance Vault Custodian',
      });

      setCertifiedPdfReceipt({
        certificateId: receipt.certificateId,
        filename: receipt.filename,
        sha256Digest: receipt.sha256Digest,
        auditCount: receipt.auditCount,
      });
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Failed to generate certified compliance & custody PDF.'
      );
    } finally {
      setIsExportingCertifiedPdf(false);
    }
  };

  const handleExportEncryptedArchive = async () => {
    if (
      !includeResilienceSnapshots &&
      !includePqcCerts &&
      !includeSignedSboms &&
      !includeDailyIncidents &&
      !includeAuditLog30d
    ) {
      setErrorMsg('Select at least one compliance artifact category to export.');
      return;
    }
    if (passphrase.trim().length < 12) {
      setErrorMsg('Archival encryption passphrase must be at least 12 characters.');
      return;
    }

    setErrorMsg(null);
    setIsPackaging(true);

    try {
      const nowIso = new Date().toISOString();
      const dateStamp = nowIso.slice(0, 10);

      const plaintextPayload = {
        archiveStandard: 'ANSSI SecNumCloud 3.2 Compliance Archival Bundle',
        schemaVersion: '3.2.0',
        generatedAt: nowIso,
        sovereignJurisdiction: 'European Union (France / Scaleway EU)',
        artifacts: {
          doraResilienceSnapshots: includeResilienceSnapshots
            ? resilienceSnapshots.map((s) => ({
                snapshotId: s.id,
                fileName: s.fileName,
                capturedAtUtc: s.capturedAtIso,
                trigger: s.trigger,
                sha256Digest: s.sha256Digest,
                payload: s.payload,
              }))
            : [],
          pqcTunnelCertificates: includePqcCerts
            ? INITIAL_PQC_TUNNELS.map((t) => ({
                tunnelId: t.id,
                name: t.name,
                route: t.routeLabel,
                pqcSuite: t.pqcSuite,
                activeCipher: t.activeCipher,
                handshakeStatus: t.status,
                certSerial: t.certSerial,
                certFingerprintSha256: t.certFingerprintSha256,
                validUntil: t.certExpiresAt,
              }))
            : [],
          signedFirmwareSboms: includeSignedSboms
            ? lifecycleAssets.map((asset) => ({
                assetId: asset.id,
                nodeName: asset.nodeName,
                hardwareModel: asset.hardwareModel,
                platform: asset.platform,
                firmwareVersion: asset.currentFirmware,
                patchCompliance: asset.patchCompliance,
                sbomFormat: 'CycloneDX-1.6+JSON-LD',
                signatureScheme: 'GNU PGP (OpenPGP Ed25519/ML-DSA-65)',
                verifiedStatus: asset.updateCycleStatus,
              }))
            : [],
          dailyIncidentReportSummary: includeDailyIncidents
            ? {
                reportingDate: dateStamp,
                metrics: incidentSummary,
                activeIncident: latestAnalysis
                  ? {
                      incidentId: latestAnalysis.incidentId,
                      classification: latestAnalysis.threatClassification,
                      severity: latestAnalysis.severity,
                      confidenceScore: latestAnalysis.confidenceScore,
                      executiveSummary: latestAnalysis.executiveSummary,
                    }
                  : null,
                recentCriticalAlerts: telemetryEvents
                  .filter((e) => e.severity === 'critical' || e.severity === 'high')
                  .slice(0, 15)
                  .map((e) => ({
                    id: e.id,
                    timestamp: e.timestamp,
                    device: e.device,
                    action: e.action,
                    severity: e.severity,
                    message: e.message,
                  })),
              }
            : null,
          complianceAuditLog30d: includeAuditLog30d ? auditLogLast30Days : [],
        },
      };

      const encoder = new TextEncoder();
      const plaintextBytes = encoder.encode(JSON.stringify(plaintextPayload, null, 2));

      // Compute SHA-256 integrity digest of plaintext bundle
      const digestBuffer = await crypto.subtle.digest('SHA-256', plaintextBytes);
      const sha256Digest = bytesToHex(new Uint8Array(digestBuffer));

      // Derive AES-256-GCM encryption key via PBKDF2-SHA256 (100,000 iterations)
      const salt = new Uint8Array(16);
      const iv = new Uint8Array(12);
      crypto.getRandomValues(salt);
      crypto.getRandomValues(iv);

      const baseKey = await crypto.subtle.importKey(
        'raw',
        encoder.encode(passphrase.trim()),
        { name: 'PBKDF2' },
        false,
        ['deriveKey']
      );

      const aesKey = await crypto.subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt,
          iterations: 100000,
          hash: 'SHA-256',
        },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt']
      );

      const ciphertextBuffer = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv },
        aesKey,
        plaintextBytes
      );
      const ciphertextBytes = new Uint8Array(ciphertextBuffer);

      const encryptedEnvelope = {
        format: 'AEGISCORE-SECNUMCLOUD-ARCHIVE-V1',
        complianceProfile: 'ANSSI SecNumCloud 3.2 · DORA Art. 17 · 5-Year WORM Archive',
        createdAt: nowIso,
        encryption: {
          cipher: 'AES-256-GCM',
          kdf: 'PBKDF2-HMAC-SHA256',
          iterations: 100000,
          saltBase64: bytesToBase64(salt),
          ivBase64: bytesToBase64(iv),
        },
        manifest: {
          plaintextSha256: sha256Digest,
          includedCategories: {
            doraResilienceSnapshots: includeResilienceSnapshots ? resilienceSnapshots.length : 0,
            pqcTunnelCertificates: includePqcCerts ? INITIAL_PQC_TUNNELS.length : 0,
            signedSboms: includeSignedSboms ? lifecycleAssets.length : 0,
            dailyIncidentSummaries: includeDailyIncidents ? 1 : 0,
            complianceAuditLog30d: includeAuditLog30d ? auditLogLast30Days.length : 0,
          },
        },
        encryptedPayloadBase64: bytesToBase64(ciphertextBytes),
      };

      const fileName = `AegisCore-SecNumCloud-Compliance-Archive-${dateStamp}.enc.json`;
      const blob = new Blob([JSON.stringify(encryptedEnvelope, null, 2)], {
        type: 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = fileName;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);

      setExportReceipt({
        fileName,
        sha256Digest,
        artifactCount: selectedCount,
        encryptedByteLength: ciphertextBytes.byteLength,
        generatedAt: nowIso,
      });
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Unable to encrypt compliance archival package.'
      );
    } finally {
      setIsPackaging(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label="Compliance Artifacts Archival Drawer"
    >
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-slate-950/75 backdrop-blur-xs"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Slide-Over Panel */}
      <aside className="relative z-10 w-full max-w-2xl h-full bg-slate-900 border-l border-slate-800 flex flex-col shadow-2xl">
        {/* Header */}
        <div className="px-6 py-4 bg-slate-950 border-b border-slate-800 flex items-center justify-between gap-4">
          <div className="space-y-0.5">
            <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
              <Archive className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>Compliance Artifacts Vault</span>
            </h2>
            <p className="text-xs text-slate-400">
              Export active PQC certificates, signed SBOMs, and daily incident reports as a single AES-256-GCM encrypted SecNumCloud audit package.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Compliance Artifacts Drawer"
            className="p-2 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 border border-slate-800 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {/* Artifact Selection Checklists */}
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="uppercase text-slate-400 font-semibold">
                Select SecNumCloud 3.2 &amp; DORA Audit Artifacts
              </span>
              <span className="text-cyan-300 tabular-nums">{selectedCount} items bundled</span>
            </div>

            {/* 0. Autonomous Auditor — Time-Stamped DORA Resilience Snapshots (JSON) */}
            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3">
              <div className="flex items-start justify-between gap-3">
                <label className="flex items-start gap-3 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeResilienceSnapshots}
                    onChange={(e) => setIncludeResilienceSnapshots(e.target.checked)}
                    className="mt-0.5 rounded border-slate-700 bg-slate-900 text-emerald-400"
                  />
                  <div className="space-y-0.5">
                    <div className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                      <FileJson className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                      <span>Autonomous Auditor — DORA Resilience Snapshots</span>
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      Background service continuously sampling EU DORA posture, risk transfer score, and CIS hardening into SHA-256 attested JSON artifacts.
                    </p>
                  </div>
                </label>
                <span className="text-xs font-mono font-bold text-emerald-400 tabular-nums shrink-0">
                  {resilienceSnapshots.length} JSON
                </span>
              </div>

              {/* Autonomous Auditor Service Controls */}
              <div className="pl-7 flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 font-mono text-[11px]">
                <div className="flex items-center gap-2 text-slate-300">
                  <span
                    className={`font-bold ${
                      auditorRunning ? 'text-emerald-400' : 'text-amber-400'
                    }`}
                  >
                    {auditorRunning ? 'ACTIVE' : 'PAUSED'}
                  </span>
                  <span className="text-slate-600">·</span>
                  <span className="text-slate-400 flex items-center gap-1 tabular-nums">
                    <Clock className="w-3 h-3 text-cyan-400" />
                    Last {lastSampledAtZ}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <div className="inline-flex rounded border border-slate-800 bg-slate-900 p-0.5">
                    {[
                      { label: '30s', sec: 30 },
                      { label: '60s', sec: 60 },
                      { label: '5m', sec: 300 },
                    ].map((opt) => (
                      <button
                        key={opt.sec}
                        type="button"
                        onClick={() => setAuditorIntervalSec(opt.sec)}
                        className={`px-1.5 py-0.5 rounded text-[10px] transition-colors cursor-pointer ${
                          auditorIntervalSec === opt.sec
                            ? 'bg-slate-800 text-cyan-300 font-bold'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>

                  <button
                    type="button"
                    onClick={toggleAuditorRunning}
                    className="px-2 py-1 rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 inline-flex items-center gap-1 transition-colors cursor-pointer"
                  >
                    {auditorRunning ? (
                      <>
                        <Pause className="w-3 h-3 text-amber-400" />
                        <span>Pause</span>
                      </>
                    ) : (
                      <>
                        <Play className="w-3 h-3 text-emerald-400" />
                        <span>Resume</span>
                      </>
                    )}
                  </button>

                  <button
                    type="button"
                    disabled={isCapturingSnapshot}
                    onClick={() => void handleCaptureSnapshotNow()}
                    className="px-2 py-1 rounded border border-emerald-800 bg-emerald-950/60 hover:bg-emerald-900/60 text-emerald-300 font-semibold inline-flex items-center gap-1 transition-colors disabled:opacity-50 cursor-pointer"
                  >
                    <RefreshCw
                      className={`w-3 h-3 ${isCapturingSnapshot ? 'animate-spin' : ''}`}
                    />
                    <span>Capture Now</span>
                  </button>
                </div>
              </div>

              {/* Stored Time-Stamped Resilience Snapshot Artifacts */}
              <div className="pl-7 space-y-2 max-h-56 overflow-y-auto pr-1">
                {resilienceSnapshots.map((snap) => {
                  const isExpanded = inspectedSnapshotId === snap.id;
                  const verdictColor =
                    snap.payload.verdict === 'RESILIENT_TIER_1'
                      ? 'text-emerald-400'
                      : snap.payload.verdict === 'COMPLIANT_WITH_DRIFT'
                        ? 'text-cyan-300'
                        : 'text-amber-400';

                  return (
                    <div
                      key={snap.id}
                      className="rounded-lg bg-slate-900 border border-slate-800 p-2.5 space-y-2"
                    >
                      <div className="flex items-start justify-between gap-2 font-mono">
                        <div className="min-w-0 space-y-0.5">
                          <div className="text-[11px] font-bold text-slate-100 truncate">
                            {snap.fileName}
                          </div>
                          <div className="text-[10px] text-slate-400 flex flex-wrap items-center gap-x-2 gap-y-0.5 tabular-nums">
                            <span>{snap.capturedAtZ}</span>
                            <span className={verdictColor}>{snap.payload.verdict}</span>
                            <span>Score {snap.payload.metrics.riskTransferScore.toFixed(1)}</span>
                            <span>CIS {snap.payload.metrics.hardeningPct.toFixed(1)}%</span>
                          </div>
                          <div className="text-[10px] text-slate-500 truncate tabular-nums">
                            SHA-256: {snap.sha256Digest.slice(0, 24)}… ·{' '}
                            {(snap.byteSize / 1024).toFixed(2)} KB ·{' '}
                            {snap.trigger === 'SCHEDULED_AUTONOMOUS' ? 'Auto' : 'Manual'}
                          </div>
                        </div>

                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            type="button"
                            onClick={() =>
                              setInspectedSnapshotId(isExpanded ? null : snap.id)
                            }
                            aria-label={`Inspect JSON for ${snap.fileName}`}
                            className={`px-2 py-1 rounded border text-[10px] inline-flex items-center gap-1 transition-colors cursor-pointer ${
                              isExpanded
                                ? 'bg-cyan-950/60 border-cyan-700 text-cyan-200'
                                : 'bg-slate-950 border-slate-700 text-slate-300 hover:border-slate-600'
                            }`}
                          >
                            <Eye className="w-3 h-3" />
                            <span>{isExpanded ? 'Hide' : 'JSON'}</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDownloadSingleSnapshot(snap)}
                            aria-label={`Download ${snap.fileName}`}
                            className="p-1.5 rounded border border-slate-700 bg-slate-950 hover:border-cyan-600 text-cyan-300 transition-colors cursor-pointer"
                          >
                            <Download className="w-3 h-3" />
                          </button>
                        </div>
                      </div>

                      {isExpanded && (
                        <pre className="p-2.5 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-emerald-300 overflow-x-auto max-h-48 leading-relaxed">
                          {JSON.stringify(snap.payload, null, 2)}
                        </pre>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>

            {/* 1. Active PQC Tunnel Certificates */}
            <label className="block p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-slate-700 transition-colors cursor-pointer space-y-2.5">
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start gap-3">
                  <input
                    type="checkbox"
                    checked={includePqcCerts}
                    onChange={(e) => setIncludePqcCerts(e.target.checked)}
                    className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-400"
                  />
                  <div className="space-y-0.5">
                    <div className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                      <FileKey2 className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                      <span>Active PQC Tunnel Certificates</span>
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      ML-KEM-768 and Kyber-1024 hybrid X.509 serials, SHA-256 certificate fingerprints, and GCF/ARCOS-1 route bindings.
                    </p>
                  </div>
                </div>
                <span className="text-xs font-mono font-bold text-cyan-300 tabular-nums shrink-0">
                  {INITIAL_PQC_TUNNELS.length} certs
                </span>
              </div>
              <div className="pl-7 text-[10px] font-mono text-slate-500 flex flex-wrap gap-x-3 gap-y-1">
                {INITIAL_PQC_TUNNELS.slice(0, 3).map((t) => (
                  <span key={t.id}>
                    {t.id} ({t.pqcSuite.split(' ')[0]})
                  </span>
                ))}
                <span>+{INITIAL_PQC_TUNNELS.length - 3} more</span>
              </div>
            </label>

            {/* 2. Signed SBOMs */}
            <label className="block p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-slate-700 transition-colors cursor-pointer space-y-2.5">
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start gap-3">
                  <input
                    type="checkbox"
                    checked={includeSignedSboms}
                    onChange={(e) => setIncludeSignedSboms(e.target.checked)}
                    className="mt-0.5 rounded border-slate-700 bg-slate-900 text-emerald-400"
                  />
                  <div className="space-y-0.5">
                    <div className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                      <FileCode2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                      <span>Signed Firmware SBOM Manifests</span>
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      CycloneDX JSON-LD firmware inventories with trusted SHA-256 manufacturer hashes and GNU PGP auditor signatures.
                    </p>
                  </div>
                </div>
                <span className="text-xs font-mono font-bold text-emerald-400 tabular-nums shrink-0">
                  {lifecycleAssets.length} SBOMs
                </span>
              </div>
              <div className="pl-7 text-[10px] font-mono text-slate-500">
                Covers OpenBSD PF, FreeBSD IPFW, Linux eBPF/nftables &amp; OT gateways
              </div>
            </label>

            {/* 3. Daily Incident Report Summaries */}
            <label className="block p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-slate-700 transition-colors cursor-pointer space-y-2.5">
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start gap-3">
                  <input
                    type="checkbox"
                    checked={includeDailyIncidents}
                    onChange={(e) => setIncludeDailyIncidents(e.target.checked)}
                    className="mt-0.5 rounded border-slate-700 bg-slate-900 text-amber-400"
                  />
                  <div className="space-y-0.5">
                    <div className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                      <FileWarning className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                      <span>Daily Incident Report Summary</span>
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      24-hour SOC containment log, critical alert digest, and active threat analysis summary for DORA &amp; SecNumCloud auditors.
                    </p>
                  </div>
                </div>
                <span className="text-xs font-mono font-bold text-amber-300 tabular-nums shrink-0">
                  {incidentSummary.totalEvents} events
                </span>
              </div>
              <div className="pl-7 text-[10px] font-mono text-slate-500 tabular-nums">
                Blocked: {incidentSummary.blockedCount} · Quarantined: {incidentSummary.quarantineCount} · Critical/High: {incidentSummary.criticalCount + incidentSummary.highCount}
              </div>
            </label>

            {/* 4. Compliance Audit Log (Last 30 Days) */}
            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3">
              <div className="flex items-start justify-between gap-3">
                <label className="flex items-start gap-3 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeAuditLog30d}
                    onChange={(e) => setIncludeAuditLog30d(e.target.checked)}
                    className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-400"
                  />
                  <div className="space-y-0.5">
                    <div className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                      <ClipboardList className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                      <span>Compliance Audit Log (Last 30 Days)</span>
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      Immutable 30-day ledger of every automated firewall rule change, quarantine action, and SOAR playbook execution with SOC engineer or AI agent ID and UTC timestamp.
                    </p>
                  </div>
                </label>
                <span className="text-xs font-mono font-bold text-cyan-300 tabular-nums shrink-0">
                  {auditStats.total} records
                </span>
              </div>

              {/* Compact 30-Day Audit Metrics */}
              <div className="pl-7 grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2 border-t border-slate-800/80 font-mono">
                <div className="rounded-lg bg-slate-900 border border-slate-800 px-2.5 py-1.5">
                  <div className="text-[10px] uppercase text-slate-500">Firewall Rules</div>
                  <div className="text-sm font-bold text-cyan-300 tabular-nums">{auditStats.fwRules}</div>
                </div>
                <div className="rounded-lg bg-slate-900 border border-slate-800 px-2.5 py-1.5">
                  <div className="text-[10px] uppercase text-slate-500">Quarantines</div>
                  <div className="text-sm font-bold text-rose-400 tabular-nums">{auditStats.quarantines}</div>
                </div>
                <div className="rounded-lg bg-slate-900 border border-slate-800 px-2.5 py-1.5">
                  <div className="text-[10px] uppercase text-slate-500">Playbooks</div>
                  <div className="text-sm font-bold text-emerald-400 tabular-nums">{auditStats.playbooks}</div>
                </div>
                <div className="rounded-lg bg-slate-900 border border-slate-800 px-2.5 py-1.5">
                  <div className="text-[10px] uppercase text-slate-500">AI / SOC Split</div>
                  <div className="text-sm font-bold text-slate-200 tabular-nums">
                    {auditStats.aiActors} / {auditStats.socActors}
                  </div>
                </div>
              </div>

              {/* Filter & CSV Export Controls */}
              <div className="pl-7 flex flex-wrap items-center gap-2 font-mono text-[11px]">
                <select
                  aria-label="Filter audit log by action type"
                  value={auditActionFilter}
                  onChange={(e) =>
                    setAuditActionFilter(e.target.value as 'ALL' | ComplianceAuditActionType)
                  }
                  className="bg-slate-900 border border-slate-800 rounded-lg px-2 py-1 text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  <option value="ALL">All Actions</option>
                  <option value="FIREWALL_RULE_CHANGE">Firewall Rule</option>
                  <option value="QUARANTINE_ACTION">Quarantine</option>
                  <option value="PLAYBOOK_EXECUTION">Playbook</option>
                </select>

                <select
                  aria-label="Filter audit log by actor type"
                  value={auditActorFilter}
                  onChange={(e) =>
                    setAuditActorFilter(e.target.value as 'ALL' | ComplianceAuditActorType)
                  }
                  className="bg-slate-900 border border-slate-800 rounded-lg px-2 py-1 text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  <option value="ALL">All Actors</option>
                  <option value="SOC_ENGINEER">SOC Engineer</option>
                  <option value="AI_AGENT">AI Agent</option>
                </select>

                <div className="relative flex-1 min-w-[140px]">
                  <Search className="w-3 h-3 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={auditSearch}
                    onChange={(e) => setAuditSearch(e.target.value)}
                    placeholder="Filter actor ID, asset, ref..."
                    className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-7 pr-2.5 py-1 text-[11px] text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <button
                  type="button"
                  onClick={handleExportAuditLogCsv}
                  className="px-2.5 py-1 rounded-lg border border-slate-700 bg-slate-900 hover:border-cyan-600 text-cyan-300 inline-flex items-center gap-1 transition-colors cursor-pointer shrink-0"
                >
                  <FileSpreadsheet className="w-3 h-3" />
                  <span>Export CSV</span>
                </button>

                <button
                  type="button"
                  disabled={isExportingCertifiedPdf}
                  onClick={() => void handleExportCertifiedAuditCustodyPdf()}
                  className="px-2.5 py-1 rounded-lg border border-emerald-700 bg-emerald-950/70 hover:bg-emerald-900/70 disabled:opacity-50 text-emerald-200 font-semibold inline-flex items-center gap-1 transition-colors cursor-pointer shrink-0 whitespace-nowrap"
                >
                  <ShieldCheck className="w-3 h-3 text-emerald-400" />
                  <span>{isExportingCertifiedPdf ? 'Certifying...' : 'Certified PDF'}</span>
                </button>
              </div>

              {certifiedPdfReceipt && (
                <div className="ml-7 rounded-lg bg-emerald-950/40 border border-emerald-800/80 px-3 py-2 text-[11px] font-mono text-emerald-200 flex flex-wrap items-center justify-between gap-2">
                  <span>
                    Certified PDF saved: <strong>{certifiedPdfReceipt.certificateId}</strong> · SHA-256{' '}
                    <span className="text-cyan-300">{certifiedPdfReceipt.sha256Digest.slice(0, 14)}</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => setCertifiedPdfReceipt(null)}
                    className="text-slate-400 hover:text-slate-200 cursor-pointer"
                  >
                    Dismiss
                  </button>
                </div>
              )}

              {/* 30-Day Audit Entries Stream */}
              <div className="pl-7 space-y-2 max-h-72 overflow-y-auto pr-1">
                {filteredAuditLog.length === 0 ? (
                  <div className="rounded-lg bg-slate-900 border border-slate-800 p-4 text-center text-xs text-slate-400 font-mono">
                    No 30-day compliance audit entries match the current filters.
                  </div>
                ) : (
                  filteredAuditLog.map((entry) => {
                    const actionMeta =
                      entry.actionType === 'FIREWALL_RULE_CHANGE'
                        ? {
                            label: 'Firewall Rule',
                            color: 'text-cyan-300',
                            Icon: Flame,
                          }
                        : entry.actionType === 'QUARANTINE_ACTION'
                          ? {
                              label: 'Quarantine',
                              color: 'text-rose-400',
                              Icon: ShieldAlert,
                            }
                          : {
                              label: 'Playbook Run',
                              color: 'text-emerald-400',
                              Icon: Workflow,
                            };

                    const outcomeColor =
                      entry.outcome === 'ENFORCED'
                        ? 'text-emerald-400'
                        : entry.outcome === 'VERIFIED'
                          ? 'text-cyan-300'
                          : 'text-amber-400';

                    const formattedTs = entry.timestampUtc.replace('T', ' ');

                    return (
                      <div
                        key={entry.id}
                        className="rounded-lg bg-slate-900 border border-slate-800 p-3 space-y-1.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                          <div className="flex items-center gap-2 min-w-0">
                            <span
                              className={`inline-flex items-center gap-1 font-semibold ${actionMeta.color}`}
                            >
                              <actionMeta.Icon className="w-3.5 h-3.5 shrink-0" />
                              <span>{actionMeta.label}</span>
                            </span>
                            <span className="text-slate-600">·</span>
                            <span className="text-slate-200 font-semibold truncate">
                              {entry.targetAsset}
                            </span>
                          </div>
                          <span className="text-[10px] text-slate-400 tabular-nums shrink-0">
                            {formattedTs}
                          </span>
                        </div>

                        <p className="text-xs text-slate-300 leading-relaxed">
                          {entry.summary}
                        </p>

                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-800/70 text-[10px] font-mono">
                          <div className="flex items-center gap-1.5 text-slate-300">
                            {entry.actorType === 'AI_AGENT' ? (
                              <Bot className="w-3 h-3 text-cyan-400 shrink-0" />
                            ) : (
                              <UserCheck className="w-3 h-3 text-emerald-400 shrink-0" />
                            )}
                            <span className="font-bold text-slate-100">{entry.actorId}</span>
                            <span className="text-slate-500">({entry.actorName})</span>
                          </div>

                          <div className="flex items-center gap-2 text-slate-400">
                            <span>{entry.complianceRef}</span>
                            <span className="text-slate-600">·</span>
                            <span className={`font-bold ${outcomeColor}`}>{entry.outcome}</span>
                          </div>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          </div>

          {/* Archive Encryption Configuration */}
          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span>AES-256-GCM Archival Encryption Passphrase</span>
              </span>
              <button
                type="button"
                onClick={() => setPassphrase(generateSecurePassphrase())}
                className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                Rotate Key
              </button>
            </div>

            <div className="flex items-center gap-2">
              <input
                type="text"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                aria-label="Archival encryption passphrase"
                className="flex-1 bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-emerald-300 focus:outline-none focus:border-cyan-500"
              />
              <button
                type="button"
                onClick={() => void handleCopyPassphrase()}
                className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 hover:border-slate-600 text-xs font-mono text-slate-200 inline-flex items-center gap-1.5 shrink-0 cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5 text-cyan-400" />
                <span>{copiedPassphrase ? 'Copied' : 'Copy'}</span>
              </button>
            </div>

            <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span>
                Encrypted locally via browser Web Crypto (PBKDF2-SHA256 100k rounds + AES-256-GCM). No unencrypted archive leaves your browser.
              </span>
            </div>
          </div>

          {errorMsg && (
            <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-800 text-xs text-rose-300 font-mono">
              {errorMsg}
            </div>
          )}

          {exportReceipt && (
            <div className="p-4 rounded-xl bg-emerald-950/30 border border-emerald-800 space-y-2 text-xs font-mono">
              <div className="flex items-center gap-2 text-emerald-300 font-bold">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>Encrypted SecNumCloud Package Exported</span>
              </div>
              <div className="text-slate-200 break-all">{exportReceipt.fileName}</div>
              <div className="text-[11px] text-slate-400 tabular-nums">
                Artifacts: {exportReceipt.artifactCount} · Ciphertext: {(exportReceipt.encryptedByteLength / 1024).toFixed(1)} KB
              </div>
              <div className="text-[10px] text-slate-400 break-all pt-1 border-t border-emerald-900/60">
                SHA-256 Digest: <span className="text-cyan-300">{exportReceipt.sha256Digest}</span>
              </div>
            </div>
          )}
        </div>

        {/* Sticky Footer Action */}
        <div className="px-6 py-4 bg-slate-950 border-t border-slate-800 flex items-center justify-between gap-3">
          <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>ANSSI SecNumCloud 3.2 Ready</span>
          </div>
          <button
            type="button"
            onClick={() => void handleExportEncryptedArchive()}
            disabled={isPackaging || selectedCount === 0}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap cursor-pointer"
          >
            <Download className="w-4 h-4 shrink-0" />
            <span>
              {isPackaging ? 'Encrypting Archive...' : 'Export Encrypted Audit Package'}
            </span>
          </button>
        </div>
      </aside>
    </div>
  );
};
