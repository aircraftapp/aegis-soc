import React, { useMemo, useState } from 'react';
import {
  FileCheck2,
  ShieldCheck,
  ShieldAlert,
  ShieldBan,
  Lock,
  Download,
  RefreshCw,
  Search,
  CheckCircle2,
  PenLine,
  Fingerprint,
  KeyRound,
  Copy,
} from 'lucide-react';
import {
  buildVerifiedSbomJsonLd,
  ComplianceIntegrityLogEntry,
  FirmwareSbomRecord,
  GnuPgpAuditorKeyBundle,
  IntegrityAuditEventType,
  verifyComplianceEntryGnuPgp,
  verifyComplianceHistoryChain,
} from '../utils/firmwareIntegrity';
import type { CertifiedAuditCustodyPdfReceipt } from '../utils/exportCertifiedAuditCustodyPdf';

interface ComplianceHistoryLogTabProps {
  entries: ComplianceIntegrityLogEntry[];
  sbomRecords: FirmwareSbomRecord[];
  operatorEmail: string;
  pgpKeyBundle: GnuPgpAuditorKeyBundle | null;
  isSigningAuditTrail: boolean;
  onSignAuditTrail: (signerEmail: string, signerRole: string) => Promise<void>;
  onEnsureEntryPgpSigned: (
    entry: ComplianceIntegrityLogEntry,
    signerEmail: string,
    signerRole: string
  ) => Promise<{ entry: ComplianceIntegrityLogEntry; keyBundle: GnuPgpAuditorKeyBundle }>;
  onAddSignedAttestation: (note: string, signerEmail: string, signerRole: string) => Promise<void>;
  onTriggerRescan: () => Promise<void>;
  isRescanning: boolean;
}

const EVENT_LABELS: Record<IntegrityAuditEventType, string> = {
  RESCAN_SWEEP: 'Integrity Rescan',
  TAMPER_DETECTED: 'Tamper Detected',
  QUARANTINE_ISOLATION: 'Quarantine Playbook',
  GOLDEN_RESTORE: 'Golden Image Restore',
  ADMIN_ATTESTATION: 'Admin Sign-Off',
};

export const ComplianceHistoryLogTab: React.FC<ComplianceHistoryLogTabProps> = ({
  entries,
  sbomRecords,
  operatorEmail,
  pgpKeyBundle,
  isSigningAuditTrail,
  onSignAuditTrail,
  onEnsureEntryPgpSigned,
  onAddSignedAttestation,
  onTriggerRescan,
  isRescanning,
}) => {
  const [eventFilter, setEventFilter] = useState<'ALL' | IntegrityAuditEventType>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [signerInput, setSignerInput] = useState(operatorEmail);
  const [signerRoleInput, setSignerRoleInput] = useState('CISO · SecNumCloud Lead Auditor');
  const [attestationNote, setAttestationNote] = useState('');
  const [isSigning, setIsSigning] = useState(false);
  const [downloadingSbomEntryId, setDownloadingSbomEntryId] = useState<string | null>(null);

  const [chainVerification, setChainVerification] = useState<{
    checked: boolean;
    valid: boolean;
    checkedCount: number;
    chainRootDigest: string;
    brokenAtSequence?: number;
  } | null>(null);
  const [isVerifyingChain, setIsVerifyingChain] = useState(false);
  const [selectedEntryId, setSelectedEntryId] = useState<string | null>(null);
  const [singlePgpCheckMsg, setSinglePgpCheckMsg] = useState<{
    entryId: string;
    valid: boolean;
    text: string;
  } | null>(null);
  const [copiedPgpBlock, setCopiedPgpBlock] = useState(false);

  const newestFirstEntries = useMemo(() => [...entries].reverse(), [entries]);

  const pgpVerifiedCount = useMemo(
    () => entries.filter((e) => e.pgpSignatureStatus === 'VERIFIED').length,
    [entries]
  );

  const filteredEntries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return newestFirstEntries.filter((entry) => {
      if (eventFilter !== 'ALL' && entry.eventType !== eventFilter) return false;
      if (!q) return true;
      return (
        entry.targetScope.toLowerCase().includes(q) ||
        entry.summary.toLowerCase().includes(q) ||
        entry.authorizedBy.toLowerCase().includes(q) ||
        entry.recordSha256Hash.toLowerCase().includes(q) ||
        (entry.pgpKeyId || '').toLowerCase().includes(q) ||
        entry.userSignatureHex.toLowerCase().includes(q)
      );
    });
  }, [newestFirstEntries, eventFilter, searchQuery]);

  const selectedEntry = useMemo(
    () => entries.find((e) => e.id === selectedEntryId) || newestFirstEntries[0] || null,
    [entries, newestFirstEntries, selectedEntryId]
  );

  const handleVerifyChain = async () => {
    setIsVerifyingChain(true);
    try {
      const result = await verifyComplianceHistoryChain(entries);
      setChainVerification({
        checked: true,
        ...result,
      });
    } finally {
      setIsVerifyingChain(false);
    }
  };

  const handleReverifySelectedPgp = async (entry: ComplianceIntegrityLogEntry) => {
    if (!pgpKeyBundle) {
      setSinglePgpCheckMsg({
        entryId: entry.id,
        valid: false,
        text: 'Click "Sign Audit Trail" first to generate and bind the GNU PGP signing key.',
      });
      return;
    }
    const res = await verifyComplianceEntryGnuPgp(entry, pgpKeyBundle.publicKey);
    setSinglePgpCheckMsg({
      entryId: entry.id,
      valid: res.valid,
      text: res.valid
        ? `openpgp.verify() PASSED · Key ID 0x${res.keyId} · Ed25519 signature authentic.`
        : res.reason || 'Signature verification failed.',
    });
  };

  const handleSignAttestationSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanedNote = attestationNote.trim();
    const cleanedSigner = signerInput.trim() || operatorEmail;
    if (!cleanedNote) return;

    setIsSigning(true);
    try {
      await onAddSignedAttestation(
        cleanedNote,
        cleanedSigner,
        signerRoleInput.trim() || 'SecNumCloud Auditor'
      );
      setAttestationNote('');
      setChainVerification(null);
    } finally {
      setIsSigning(false);
    }
  };

  const handleDownloadPublicKey = () => {
    if (!pgpKeyBundle) return;
    const blob = new Blob([pgpKeyBundle.publicKeyArmored], { type: 'application/pgp-keys' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-secnumcloud-auditor-${pgpKeyBundle.keyId.toLowerCase()}.asc`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopyArmoredPgp = async (armored: string) => {
    try {
      await navigator.clipboard.writeText(armored);
      setCopiedPgpBlock(true);
      setTimeout(() => setCopiedPgpBlock(false), 2000);
    } catch {
      // Clipboard API unavailable in restricted iframe
    }
  };

  // Generate & download signed JSON-LD Verified SBOM document for offline SecNumCloud filing
  const handleDownloadVerifiedSbomJsonLd = async (entry: ComplianceIntegrityLogEntry) => {
    setDownloadingSbomEntryId(entry.id);
    try {
      let signedEntry = entry;
      let activeBundle = pgpKeyBundle;

      if (entry.pgpSignatureStatus !== 'VERIFIED' || !entry.pgpSignedMessageArmored || !activeBundle) {
        const ensured = await onEnsureEntryPgpSigned(
          entry,
          signerInput.trim() || operatorEmail,
          signerRoleInput.trim() || 'CISO · SecNumCloud Lead Auditor'
        );
        signedEntry = ensured.entry;
        activeBundle = ensured.keyBundle;
      }

      const jsonLdDoc = buildVerifiedSbomJsonLd({
        entry: signedEntry,
        sbomRecords,
        pgpKeyBundle: activeBundle,
      });

      const blob = new Blob([JSON.stringify(jsonLdDoc, null, 2)], {
        type: 'application/ld+json',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `secnumcloud-verified-sbom-seq-${String(signedEntry.sequenceNumber).padStart(3, '0')}.jsonld`;
      a.click();
      URL.revokeObjectURL(url);
    } finally {
      setDownloadingSbomEntryId(null);
    }
  };

  const handleExportJsonArchive = () => {
    const payload = {
      standard: 'ANSSI SecNumCloud v3.2 (§12.4 Integrity Verification & §19.6 Immutable Archiving)',
      retentionPolicy: '5-Year WORM Sovereign EU Archive',
      exportedAtUtc: new Date().toISOString(),
      exportedBy: signerInput.trim() || operatorEmail,
      gnuPgpPublicKeyFingerprint: pgpKeyBundle?.fingerprint || null,
      gnuPgpPublicKeyArmored: pgpKeyBundle?.publicKeyArmored || null,
      totalRecords: entries.length,
      pgpSignedRecords: pgpVerifiedCount,
      chainRootSha256: entries[entries.length - 1]?.recordSha256Hash || '',
      records: entries,
    };

    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `secnumcloud-firmware-compliance-history-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportCsvArchive = () => {
    const headers = [
      'Sequence',
      'EventType',
      'Verdict',
      'VerifiedSignature',
      'PgpKeyId',
      'TargetScope',
      'DevicesChecked',
      'Mismatches',
      'AuthorizedBy',
      'SignerRole',
      'SignedAuthorizationTimestampUTC',
      'UserSignatureHex',
      'SecNumCloudControlRef',
      'RetentionUntil',
      'PreviousRecordHash',
      'RecordSha256Hash',
    ];
    const escape = (val: string | number) => `"${String(val).replace(/"/g, '""')}"`;
    const rows = entries.map((e) =>
      [
        e.sequenceNumber,
        e.eventType,
        e.verdict,
        e.pgpSignatureStatus || 'UNSIGNED',
        e.pgpKeyId || '',
        e.targetScope,
        e.devicesCheckedCount,
        e.mismatchesDetectedCount,
        e.authorizedBy,
        e.signerRole,
        e.signedAuthorizationTimestampUtc,
        e.userSignatureHex,
        e.secNumCloudControlRef,
        e.retentionUntilIso,
        e.previousRecordHash,
        e.recordSha256Hash,
      ]
        .map(escape)
        .join(',')
    );
    const csv = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `secnumcloud-firmware-compliance-history-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const [isExportingCertifiedPdf, setIsExportingCertifiedPdf] = useState(false);
  const [certifiedPdfReceipt, setCertifiedPdfReceipt] = useState<CertifiedAuditCustodyPdfReceipt | null>(null);

  const handleExportCertifiedPdf = async () => {
    setIsExportingCertifiedPdf(true);
    try {
      const { exportCertifiedAuditAndCustodyPdf } = await import('../utils/exportCertifiedAuditCustodyPdf');
      const custodyBlocks = entries.map((e) => ({
        stageIndex: e.sequenceNumber,
        phaseLabel: EVENT_LABELS[e.eventType] || e.eventType,
        timestampUtc: e.signedAuthorizationTimestampUtc,
        custodian: `${e.authorizedBy} (${e.signerRole})`,
        systemRef: e.targetScope,
        actionSummary: `${e.verdict} — ${e.summary}`,
        artifactRef: e.pgpKeyId ? `PGP:${e.pgpKeyId}` : `SEQ-${e.sequenceNumber}`,
        prevHash: e.previousRecordHash,
        blockHash: e.recordSha256Hash,
        linkValid: chainVerification ? chainVerification.valid : true,
      }));
      const auditLogEntries = entries.map((e) => ({
        id: e.id,
        timestampUtc: e.signedAuthorizationTimestampUtc,
        actionType:
          e.eventType === 'QUARANTINE_ISOLATION'
            ? ('QUARANTINE_ACTION' as const)
            : ('PLAYBOOK_EXECUTION' as const),
        actorType: 'SOC_ENGINEER' as const,
        actorId: e.authorizedBy,
        actorName: e.signerRole,
        targetAsset: e.targetScope,
        complianceRef: e.secNumCloudControlRef,
        outcome:
          e.verdict === 'VERIFIED' || e.verdict === 'ATTESTED'
            ? ('VERIFIED' as const)
            : e.verdict === 'QUARANTINED'
              ? ('ENFORCED' as const)
              : ('REVERTED' as const),
        summary: e.summary,
      }));
      const receipt = await exportCertifiedAuditAndCustodyPdf({
        reportTitle: 'Certified SecNumCloud Compliance Audit Log & Chain of Custody Report',
        incidentId: `SECNUMCLOUD-LEDGER-${entries.length}`,
        incidentTitle: 'Immutable Firmware Integrity & GNU PGP Chain of Custody History',
        jurisdiction: 'ANSSI SecNumCloud 3.2 · EU eIDAS Art. 41 · ISO/IEC 27037 · DORA',
        chainIntact: chainVerification ? chainVerification.valid : true,
        custodyBlocks,
        auditLogEntries,
        generatedBy: signerInput.trim() || operatorEmail,
      });
      setCertifiedPdfReceipt(receipt);
    } finally {
      setIsExportingCertifiedPdf(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* SecNumCloud Archiving Header & GNU PGP Sign Audit Trail Actions */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
          <div className="space-y-0.5">
            <div className="text-[11px] font-mono text-slate-400">
              ANSSI SecNumCloud 3.2 §12.4 &amp; §19.6 · GNU PGP (OpenPGP Ed25519) · 5-Year EU Sovereign WORM Archiving
            </div>
            <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
              <FileCheck2 className="w-5 h-5 text-cyan-400 shrink-0" />
              <span>Compliance History Log — Immutable Firmware Integrity Audit Trail</span>
            </h2>
            <p className="text-xs text-slate-400 max-w-3xl">
              Append-only cryptographic ledger of every firmware integrity verification, tamper alert, automated quarantine playbook, and GNU PGP signed authorization timestamp for SecNumCloud regulatory audits.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={isSigningAuditTrail}
              onClick={() =>
                void onSignAuditTrail(
                  signerInput.trim() || operatorEmail,
                  signerRoleInput.trim() || 'CISO · SecNumCloud Lead Auditor'
                )
              }
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-60 text-slate-950 text-xs font-bold transition-colors whitespace-nowrap cursor-pointer"
            >
              {isSigningAuditTrail ? (
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <KeyRound className="w-3.5 h-3.5" />
              )}
              <span>{isSigningAuditTrail ? 'Signing with GNU PGP...' : 'Sign Audit Trail'}</span>
            </button>

            <button
              type="button"
              data-testid="history-log-export-certified-pdf-btn"
              disabled={isExportingCertifiedPdf || entries.length === 0}
              onClick={() => void handleExportCertifiedPdf()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-purple-400 hover:bg-purple-300 disabled:opacity-60 text-slate-950 text-xs font-bold transition-colors whitespace-nowrap cursor-pointer"
            >
              <FileCheck2 className="w-3.5 h-3.5" />
              <span>{isExportingCertifiedPdf ? 'Certifying PDF...' : 'Export Certified PDF'}</span>
            </button>

            <button
              type="button"
              disabled={isVerifyingChain}
              onClick={() => void handleVerifyChain()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer"
            >
              <ShieldCheck className={`w-3.5 h-3.5 ${isVerifyingChain ? 'animate-spin' : ''}`} />
              <span>{isVerifyingChain ? 'Verifying...' : 'Verify Chain'}</span>
            </button>

            <button
              type="button"
              disabled={isRescanning}
              onClick={() => void onTriggerRescan()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${isRescanning ? 'animate-spin' : ''}`} />
              <span>Logged Rescan</span>
            </button>

            {pgpKeyBundle && (
              <button
                type="button"
                onClick={handleDownloadPublicKey}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-emerald-300 text-xs font-mono transition-colors whitespace-nowrap cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>PGP Key (.asc)</span>
              </button>
            )}

            <button
              type="button"
              onClick={handleExportJsonArchive}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              <span>JSON</span>
            </button>

            <button
              type="button"
              onClick={handleExportCsvArchive}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-slate-400" />
              <span>CSV</span>
            </button>
          </div>
        </div>

        {certifiedPdfReceipt && (
          <div className="p-3 rounded-lg bg-purple-950/35 border border-purple-500/40 text-xs font-mono text-purple-200 flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-4 h-4 text-purple-300 shrink-0" />
              <span>
                Certified PDF exported: <strong>{certifiedPdfReceipt.filename}</strong> · Cert {certifiedPdfReceipt.certificateId}
              </span>
            </span>
            <span className="text-[10px] text-purple-300">SHA-256: {certifiedPdfReceipt.sha256Digest.slice(0, 20)}...</span>
          </div>
        )}

        {/* Active GNU PGP Auditor Key Banner */}
        {pgpKeyBundle && (
          <div className="p-3.5 rounded-lg bg-emerald-950/35 border border-emerald-800/80 text-xs flex flex-col lg:flex-row lg:items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-emerald-200 min-w-0">
              <KeyRound className="w-4 h-4 text-emerald-400 shrink-0" />
              <span className="truncate">
                GNU PGP Signing Key Active: <strong className="text-white">{pgpKeyBundle.signerEmail}</strong> · OpenPGP Ed25519 (RFC 4880) ·{' '}
                <span className="font-mono tabular-nums text-emerald-300">
                  {pgpVerifiedCount}/{entries.length} entries verified
                </span>
              </span>
            </div>
            <div className="font-mono text-[11px] text-emerald-300 tabular-nums shrink-0">
              FPR: {pgpKeyBundle.fingerprint.slice(0, 20)}... · KeyID 0x{pgpKeyBundle.keyId}
            </div>
          </div>
        )}

        {/* Chain Verification Confirmation Banner */}
        {chainVerification && (
          <div
            className={`p-3.5 rounded-lg border text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2 ${
              chainVerification.valid
                ? 'bg-emerald-950/40 border-emerald-800 text-emerald-200'
                : 'bg-rose-950/50 border-rose-800 text-rose-200'
            }`}
          >
            <div className="flex items-center gap-2">
              {chainVerification.valid ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              ) : (
                <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
              )}
              <span>
                {chainVerification.valid
                  ? `Cryptographic chain intact: all ${chainVerification.checkedCount} immutable audit records verified via WebCrypto SHA-256 with zero tampering.`
                  : `Chain integrity failure detected at sequence #${chainVerification.brokenAtSequence}.`}
              </span>
            </div>
            <span className="font-mono text-[11px] text-slate-300 tabular-nums truncate">
              Root: {chainVerification.chainRootDigest.slice(0, 24)}...
            </span>
          </div>
        )}

        {/* SecNumCloud Governance Summary Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-800 rounded-lg bg-slate-950 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
          <div className="p-3.5">
            <div className="text-[11px] text-slate-400">Immutable Ledger Records</div>
            <div className="text-xl font-bold font-mono tabular-nums text-slate-100 mt-0.5">
              {entries.length}
            </div>
            <div className="text-[11px] font-mono text-slate-400">Append-only SHA-256 chain</div>
          </div>

          <div className="p-3.5">
            <div className="text-[11px] text-slate-400">GNU PGP Verified Signatures</div>
            <div
              className={`text-xl font-bold font-mono tabular-nums mt-0.5 ${
                pgpVerifiedCount === entries.length && entries.length > 0
                  ? 'text-emerald-400'
                  : pgpVerifiedCount > 0
                    ? 'text-cyan-300'
                    : 'text-amber-300'
              }`}
            >
              {pgpVerifiedCount} / {entries.length}
            </div>
            <div className="text-[11px] font-mono text-slate-400">
              {pgpVerifiedCount === entries.length
                ? 'All entries Ed25519 PGP signed'
                : 'Click Sign Audit Trail to seal'}
            </div>
          </div>

          <div className="p-3.5">
            <div className="text-[11px] text-slate-400">SecNumCloud Retention</div>
            <div className="text-xl font-bold font-mono tabular-nums text-emerald-400 mt-0.5">
              5 Years
            </div>
            <div className="text-[11px] font-mono text-slate-400">WORM Archive · EU Jurisdiction</div>
          </div>

          <div className="p-3.5">
            <div className="text-[11px] text-slate-400">Head Record Hash</div>
            <div className="text-xs font-bold font-mono tabular-nums text-slate-200 mt-2 truncate">
              {entries[entries.length - 1]?.recordSha256Hash.slice(0, 22)}...
            </div>
            <div className="text-[11px] font-mono text-slate-400">
              Seq #{String(entries[entries.length - 1]?.sequenceNumber || 0).padStart(3, '0')}
            </div>
          </div>
        </div>

        {/* User-Signed SecNumCloud Attestation Form */}
        <form
          onSubmit={(e) => void handleSignAttestationSubmit(e)}
          className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-semibold text-slate-100 flex items-center gap-2">
              <PenLine className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>Append User-Signed SecNumCloud Regulatory Attestation</span>
            </div>
            <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-emerald-400" />
              <span>
                {pgpKeyBundle
                  ? 'Auto-signed with active GNU PGP Ed25519 key & SHA-256 chain'
                  : 'Sealed with SHA-256 chain link & UTC timestamp'}
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5">
            <input
              type="email"
              value={signerInput}
              onChange={(e) => setSignerInput(e.target.value)}
              placeholder="Authorized signer email"
              required
              className="md:col-span-3 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
            <input
              type="text"
              value={signerRoleInput}
              onChange={(e) => setSignerRoleInput(e.target.value)}
              placeholder="Signer role / title"
              required
              className="md:col-span-3 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
            <input
              type="text"
              value={attestationNote}
              onChange={(e) => setAttestationNote(e.target.value)}
              placeholder="Enter signed audit decision or regulatory archive authorization statement..."
              required
              className="md:col-span-4 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
            <button
              type="submit"
              disabled={isSigning || !attestationNote.trim()}
              className="md:col-span-2 inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 text-xs font-bold transition-colors whitespace-nowrap cursor-pointer"
            >
              <Fingerprint className="w-3.5 h-3.5" />
              <span>{isSigning ? 'Signing...' : 'Sign & Archive'}</span>
            </button>
          </div>
        </form>
      </section>

      {/* Immutable Audit Trail Table (with Verified Signature Column) + Selected Cryptographic Receipt */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
            {(
              [
                { id: 'ALL', label: `All (${entries.length})` },
                { id: 'RESCAN_SWEEP', label: 'Rescans' },
                { id: 'TAMPER_DETECTED', label: 'Tamper Alerts' },
                { id: 'QUARANTINE_ISOLATION', label: 'Quarantines' },
                { id: 'GOLDEN_RESTORE', label: 'Restores' },
                { id: 'ADMIN_ATTESTATION', label: 'Sign-Offs' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setEventFilter(tab.id)}
                className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  eventFilter === tab.id
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="relative min-w-[240px]">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search signer, Key ID, or SHA-256..."
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
          {/* Left 8 Cols: Immutable Audit Ledger with Verified Signature Column */}
          <div className="xl:col-span-8 overflow-x-auto border border-slate-800 rounded-lg bg-slate-950">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                  <th className="py-2.5 px-3">Seq</th>
                  <th className="py-2.5 px-3">Event &amp; Scope</th>
                  <th className="py-2.5 px-3">Verdict</th>
                  <th className="py-2.5 px-3">User-Signed Authorization</th>
                  <th className="py-2.5 px-3">Verified Signature</th>
                  <th className="py-2.5 px-3 text-right">SecNumCloud Filing</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {filteredEntries.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-8 px-4 text-center text-slate-400">
                      No immutable audit records match the active filter.
                    </td>
                  </tr>
                ) : (
                  filteredEntries.map((entry) => {
                    const isSelected = selectedEntry?.id === entry.id;
                    return (
                      <tr
                        key={entry.id}
                        onClick={() => {
                          setSelectedEntryId(entry.id);
                          setSinglePgpCheckMsg(null);
                        }}
                        className={`cursor-pointer transition-colors ${
                          isSelected ? 'bg-slate-800/75' : 'hover:bg-slate-900/60'
                        }`}
                      >
                        <td className="py-3 px-3 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                          #{String(entry.sequenceNumber).padStart(3, '0')}
                        </td>

                        <td className="py-3 px-3 max-w-[240px]">
                          <div className="font-semibold text-slate-100 truncate">
                            {EVENT_LABELS[entry.eventType]}
                          </div>
                          <div className="text-[11px] text-slate-400 truncate mt-0.5">
                            {entry.targetScope}
                          </div>
                          <div className="text-[10px] font-mono text-slate-500 mt-0.5">
                            {entry.secNumCloudControlRef} · Retain {entry.retentionUntilIso}
                          </div>
                        </td>

                        <td className="py-3 px-3 whitespace-nowrap font-mono text-[11px]">
                          {entry.verdict === 'VERIFIED' && (
                            <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                              <ShieldCheck className="w-3.5 h-3.5" />
                              <span>Verified</span>
                            </span>
                          )}
                          {entry.verdict === 'TAMPERED' && (
                            <span className="inline-flex items-center gap-1 text-rose-400 font-bold">
                              <ShieldAlert className="w-3.5 h-3.5" />
                              <span>Tampered</span>
                            </span>
                          )}
                          {entry.verdict === 'QUARANTINED' && (
                            <span className="inline-flex items-center gap-1 text-amber-300 font-semibold">
                              <ShieldBan className="w-3.5 h-3.5" />
                              <span>Quarantined</span>
                            </span>
                          )}
                          {entry.verdict === 'ATTESTED' && (
                            <span className="inline-flex items-center gap-1 text-cyan-300 font-semibold">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              <span>Attested</span>
                            </span>
                          )}
                        </td>

                        <td className="py-3 px-3 font-mono text-[11px] whitespace-nowrap">
                          <div className="text-slate-200 tabular-nums">
                            {entry.signedAuthorizationTimestampUtc.replace('T', ' ').replace('Z', ' UTC')}
                          </div>
                          <div className="text-[10px] text-slate-400 truncate max-w-[185px]">
                            {entry.authorizedBy}
                          </div>
                        </td>

                        {/* Verified Signature Column (GNU PGP OpenPGP Ed25519) */}
                        <td className="py-3 px-3 font-mono text-[11px] whitespace-nowrap">
                          {entry.pgpSignatureStatus === 'VERIFIED' ? (
                            <div className="space-y-0.5">
                              <div className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                                <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                                <span>PGP Verified</span>
                              </div>
                              <div className="text-[10px] text-slate-400 tabular-nums">
                                0x{entry.pgpKeyId} · Ed25519
                              </div>
                            </div>
                          ) : entry.pgpSignatureStatus === 'INVALID' ? (
                            <div className="inline-flex items-center gap-1 text-rose-400 font-bold">
                              <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                              <span>Invalid Sig</span>
                            </div>
                          ) : (
                            <div className="space-y-0.5">
                              <div className="text-amber-300 font-medium">Unsigned (PGP)</div>
                              <div className="text-[10px] text-slate-500">Awaiting Sign Audit Trail</div>
                            </div>
                          )}
                        </td>

                        {/* Download Verified SBOM (Signed JSON-LD) */}
                        <td className="py-3 px-3 text-right whitespace-nowrap">
                          <button
                            type="button"
                            disabled={downloadingSbomEntryId === entry.id}
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleDownloadVerifiedSbomJsonLd(entry);
                            }}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 disabled:opacity-60 border border-slate-700 hover:border-cyan-500/60 text-cyan-300 text-[11px] font-mono transition-colors whitespace-nowrap cursor-pointer"
                          >
                            {downloadingSbomEntryId === entry.id ? (
                              <RefreshCw className="w-3 h-3 animate-spin" />
                            ) : (
                              <Download className="w-3 h-3" />
                            )}
                            <span>
                              {downloadingSbomEntryId === entry.id
                                ? 'Signing...'
                                : 'Download Verified SBOM'}
                            </span>
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Right 4 Cols: Cryptographic SecNumCloud & GNU PGP Audit Receipt Inspector */}
          {selectedEntry && (
            <div className="xl:col-span-4 border border-slate-800 rounded-lg bg-slate-950 p-4 space-y-3 text-xs">
              <div className="pb-2.5 border-b border-slate-800 flex items-start justify-between gap-2">
                <div className="space-y-0.5 min-w-0">
                  <div className="text-[11px] font-mono text-slate-400">
                    Immutable Record #{String(selectedEntry.sequenceNumber).padStart(3, '0')} · {selectedEntry.secNumCloudControlRef}
                  </div>
                  <h3 className="text-sm font-bold text-slate-100">
                    {EVENT_LABELS[selectedEntry.eventType]}
                  </h3>
                </div>
                <button
                  type="button"
                  disabled={downloadingSbomEntryId === selectedEntry.id}
                  onClick={() => void handleDownloadVerifiedSbomJsonLd(selectedEntry)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 text-slate-950 text-[10px] font-bold transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="w-3 h-3" />
                  <span>JSON-LD</span>
                </button>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">
                {selectedEntry.summary}
              </p>

              <div className="space-y-2 font-mono text-[11px] pt-1">
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div className="text-[10px] text-slate-400">User-Signed Authorization</div>
                  <div className="text-slate-100 font-semibold">{selectedEntry.authorizedBy}</div>
                  <div className="text-[10px] text-slate-400">{selectedEntry.signerRole}</div>
                  <div className="text-cyan-300 tabular-nums">
                    {selectedEntry.signedAuthorizationTimestampUtc}
                  </div>
                </div>

                {/* GNU PGP Verification Details */}
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[10px] text-slate-400">GNU PGP Signature Status</span>
                    {selectedEntry.pgpSignatureStatus === 'VERIFIED' ? (
                      <span className="text-emerald-400 font-bold">PGP Verified</span>
                    ) : (
                      <span className="text-amber-300 font-semibold">Pending PGP Seal</span>
                    )}
                  </div>

                  {selectedEntry.pgpSignedMessageArmored ? (
                    <>
                      <div className="text-[10px] text-slate-400 break-all tabular-nums">
                        Key FPR: <span className="text-emerald-300">{selectedEntry.pgpKeyFingerprint}</span>
                      </div>
                      <pre className="p-2 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-300 max-h-36 overflow-auto whitespace-pre-wrap break-all">
                        {selectedEntry.pgpSignedMessageArmored}
                      </pre>
                      <div className="flex flex-wrap items-center gap-2 pt-0.5">
                        <button
                          type="button"
                          onClick={() => void handleReverifySelectedPgp(selectedEntry)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-300 text-[10px] font-semibold cursor-pointer"
                        >
                          <ShieldCheck className="w-3 h-3" />
                          <span>Re-Verify PGP</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleCopyArmoredPgp(selectedEntry.pgpSignedMessageArmored!)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 text-[10px] cursor-pointer"
                        >
                          <Copy className="w-3 h-3" />
                          <span>{copiedPgpBlock ? 'Copied' : 'Copy PGP Block'}</span>
                        </button>
                      </div>
                      {singlePgpCheckMsg && singlePgpCheckMsg.entryId === selectedEntry.id && (
                        <div
                          className={`text-[10px] ${
                            singlePgpCheckMsg.valid ? 'text-emerald-400' : 'text-rose-400'
                          }`}
                        >
                          {singlePgpCheckMsg.text}
                        </div>
                      )}
                    </>
                  ) : (
                    <div className="text-[10px] text-slate-400">
                      Click <strong className="text-slate-200">Sign Audit Trail</strong> above to cryptographically sign every integrity record with an Ed25519 GNU PGP key.
                    </div>
                  )}
                </div>

                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div className="text-[10px] text-slate-400">Previous Record SHA-256</div>
                  <div className="text-slate-400 break-all tabular-nums">
                    {selectedEntry.previousRecordHash}
                  </div>
                </div>

                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div className="text-[10px] text-slate-400">Current Chained Record SHA-256</div>
                  <div className="text-cyan-300 break-all tabular-nums">
                    {selectedEntry.recordSha256Hash}
                  </div>
                </div>

                <div className="flex items-center justify-between text-[10px] text-slate-400 pt-1">
                  <span>Scope Checked: {selectedEntry.devicesCheckedCount} devices</span>
                  <span>WORM Retention: {selectedEntry.retentionUntilIso}</span>
                </div>
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
};
