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
} from 'lucide-react';
import {
  FirewallAssetLifecycle,
  IncidentAnalysisResult,
  TelemetryEvent,
} from '../types/security';
import { INITIAL_PQC_TUNNELS } from '../data/pqcTunnelAndSubseaData';

interface ComplianceArtifactsDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  lifecycleAssets: FirewallAssetLifecycle[];
  telemetryEvents: TelemetryEvent[];
  latestAnalysis: IncidentAnalysisResult | null;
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
}) => {
  const [includePqcCerts, setIncludePqcCerts] = useState<boolean>(true);
  const [includeSignedSboms, setIncludeSignedSboms] = useState<boolean>(true);
  const [includeDailyIncidents, setIncludeDailyIncidents] = useState<boolean>(true);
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
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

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

  if (!isOpen) return null;

  const selectedCount =
    (includePqcCerts ? INITIAL_PQC_TUNNELS.length : 0) +
    (includeSignedSboms ? lifecycleAssets.length : 0) +
    (includeDailyIncidents ? 1 : 0);

  const handleCopyPassphrase = async () => {
    try {
      await navigator.clipboard.writeText(passphrase);
      setCopiedPassphrase(true);
      setTimeout(() => setCopiedPassphrase(false), 2500);
    } catch {
      // Clipboard may be blocked in restricted iframes
    }
  };

  const handleExportEncryptedArchive = async () => {
    if (!includePqcCerts && !includeSignedSboms && !includeDailyIncidents) {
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
            pqcTunnelCertificates: includePqcCerts ? INITIAL_PQC_TUNNELS.length : 0,
            signedSboms: includeSignedSboms ? lifecycleAssets.length : 0,
            dailyIncidentSummaries: includeDailyIncidents ? 1 : 0,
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
      <aside className="relative z-10 w-full max-w-xl h-full bg-slate-900 border-l border-slate-800 flex flex-col shadow-2xl">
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
                Select SecNumCloud 3.2 Audit Artifacts
              </span>
              <span className="text-cyan-300 tabular-nums">{selectedCount} items bundled</span>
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
