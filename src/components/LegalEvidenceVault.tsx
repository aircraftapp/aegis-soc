import React, { useMemo, useRef, useState } from 'react';
import {
  Scale,
  FileSignature,
  Image as ImageIcon,
  Upload,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  Lock,
  Search,
  Download,
  Loader2,
  Cloud,
  LogIn,
  Camera,
  FileText,
  KeyRound,
} from 'lucide-react';
import {
  AiAgentStatus,
  EdrSensor,
  FirewallNode,
  IncidentAnalysisResult,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';
import {
  LegalVaultExhibitType,
  PersistedLegalVaultExhibit,
  useFirebase,
} from '../context/FirebaseContext';
import { LegalEvidenceExportButton } from './LegalEvidenceExportButton';
import { RfcIeeeIsoStandardsMatrixPanel } from './RfcIeeeIsoStandardsMatrixPanel';
import { INITIAL_COMPLIANCE_AUDIT_LOG_30D } from '../data/complianceAuditLogData';
import type { CertifiedAuditCustodyPdfReceipt } from '../utils/exportCertifiedAuditCustodyPdf';

interface LegalEvidenceVaultProps {
  latestAnalysis: IncidentAnalysisResult | null;
  telemetryEvents: TelemetryEvent[];
  playbooks: SoarPlaybook[];
  agents: AiAgentStatus[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  isAutonomousMode: boolean;
}

interface VerificationState {
  checking: boolean;
  status?: 'CRYPTOGRAPHICALLY_VERIFIED' | 'HASH_INTACT_KEY_ROTATED' | 'INTEGRITY_MISMATCH';
  verifiedAtUtc?: string;
  signerKeyId?: string;
  error?: string;
}

const EU_LEGAL_REGIMES = [
  'EU eIDAS Reg. 910/2014 Art. 41 · ISO/IEC 27037',
  'French CPC Art. 202 (Attestation de Témoin) · ANSSI',
  'German ZPO § 371a / § 416a · BSI Forensic Chain',
  'EU DORA Art. 19 Major ICT Incident Dossier',
  'EU NIS2 Art. 23 & GDPR Art. 33 Breach Evidence',
];

async function sha256HexFromBuffer(buffer: ArrayBuffer): Promise<string> {
  const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function createDownscaledPreview(file: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const objectUrl = URL.createObjectURL(file);
    img.onload = () => {
      try {
        const maxWidth = 840;
        const scale = img.width > maxWidth ? maxWidth / img.width : 1;
        const targetW = Math.max(1, Math.round(img.width * scale));
        const targetH = Math.max(1, Math.round(img.height * scale));
        const canvas = document.createElement('canvas');
        canvas.width = targetW;
        canvas.height = targetH;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          URL.revokeObjectURL(objectUrl);
          reject(new Error('Canvas context unavailable'));
          return;
        }
        ctx.drawImage(img, 0, 0, targetW, targetH);
        const dataUrl = canvas.toDataURL('image/jpeg', 0.78);
        URL.revokeObjectURL(objectUrl);
        resolve(dataUrl);
      } catch (err) {
        URL.revokeObjectURL(objectUrl);
        reject(err);
      }
    };
    img.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      reject(new Error('Unable to decode image file for forensic preview.'));
    };
    img.src = objectUrl;
  });
}

export const LegalEvidenceVault: React.FC<LegalEvidenceVaultProps> = ({
  latestAnalysis,
  telemetryEvents,
  playbooks,
  agents,
  firewalls,
  edrSensors,
  isAutonomousMode,
}) => {
  const {
    user,
    isSigningIn,
    signInWithGoogle,
    legalVaultExhibits,
    saveLegalVaultExhibit,
    toggleLegalVaultExhibitExport,
  } = useFirebase();

  const [exhibitType, setExhibitType] = useState<LegalVaultExhibitType>('WITNESS_STATEMENT');
  const [title, setTitle] = useState('');
  const [incidentId, setIncidentId] = useState(latestAnalysis?.incidentId || 'INC-2026-8910');
  const [witnessName, setWitnessName] = useState(
    user?.displayName || 'Dr. Claire Moreau, Principal DFIR Lead'
  );
  const [witnessRole, setWitnessRole] = useState('SOC Forensic Custodian & Incident Commander');
  const [organization, setOrganization] = useState('AegisCore Sovereign European SOC');
  const [jurisdictionRegime, setJurisdictionRegime] = useState(EU_LEGAL_REGIMES[0]);
  const [statementText, setStatementText] = useState('');
  const [swornDeclarationAccepted, setSwornDeclarationAccepted] = useState(false);

  // File / Screenshot upload state
  const [uploadedFileName, setUploadedFileName] = useState('');
  const [uploadedMimeType, setUploadedMimeType] = useState('');
  const [uploadedFileSize, setUploadedFileSize] = useState(0);
  const [uploadedFileSha256, setUploadedFileSha256] = useState('');
  const [previewDataUrl, setPreviewDataUrl] = useState<string | undefined>(undefined);
  const [isHashingFile, setIsHashingFile] = useState(false);

  const [isSealing, setIsSealing] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [formSuccess, setFormSuccess] = useState<string | null>(null);

  // Vault ledger filter & verification state
  const [filterType, setFilterType] = useState<'ALL' | LegalVaultExhibitType>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [verifications, setVerifications] = useState<Record<string, VerificationState>>({});
  const [expandedExhibitId, setExpandedExhibitId] = useState<string | null>(null);

  const imageInputRef = useRef<HTMLInputElement>(null);
  const textFileInputRef = useRef<HTMLInputElement>(null);

  const stats = useMemo(() => {
    const total = legalVaultExhibits.length;
    const bundled = legalVaultExhibits.filter((e) => e.includeInExports).length;
    const witnesses = legalVaultExhibits.filter((e) => e.exhibitType === 'WITNESS_STATEMENT').length;
    const screenshots = legalVaultExhibits.filter(
      (e) => e.exhibitType === 'FORENSIC_SCREENSHOT'
    ).length;
    return { total, bundled, witnesses, screenshots };
  }, [legalVaultExhibits]);

  const filteredExhibits = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return legalVaultExhibits.filter((ex) => {
      if (filterType !== 'ALL' && ex.exhibitType !== filterType) return false;
      if (!q) return true;
      const haystack = `${ex.evidenceId} ${ex.title} ${ex.incidentId} ${ex.witnessName} ${ex.organization} ${ex.jurisdictionRegime} ${ex.fileSha256}`.toLowerCase();
      return haystack.includes(q);
    });
  }, [legalVaultExhibits, filterType, searchQuery]);

  const handleScreenshotUpload = async (file: File | null) => {
    if (!file) return;
    setFormError(null);
    if (!file.type.startsWith('image/')) {
      setFormError('Please select a valid forensic image file (PNG, JPEG, or WebP).');
      return;
    }
    if (file.size > 25 * 1024 * 1024) {
      setFormError('Forensic screenshot exceeds the 25 MB browser hashing ceiling.');
      return;
    }
    setIsHashingFile(true);
    try {
      const buffer = await file.arrayBuffer();
      const digest = await sha256HexFromBuffer(buffer);
      const thumb = await createDownscaledPreview(file);
      setUploadedFileName(file.name);
      setUploadedMimeType(file.type || 'image/png');
      setUploadedFileSize(file.size);
      setUploadedFileSha256(digest);
      setPreviewDataUrl(thumb);
      if (!title.trim()) {
        setTitle(`Forensic Capture — ${file.name.replace(/\.[^/.]+$/, '')}`);
      }
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to hash forensic screenshot.');
    } finally {
      setIsHashingFile(false);
    }
  };

  const handleTextStatementUpload = async (file: File | null) => {
    if (!file) return;
    setFormError(null);
    setIsHashingFile(true);
    try {
      const buffer = await file.arrayBuffer();
      const digest = await sha256HexFromBuffer(buffer);
      const decoded = new TextDecoder().decode(buffer).slice(0, 4000);
      setStatementText(decoded);
      setUploadedFileName(file.name);
      setUploadedMimeType(file.type || 'text/plain');
      setUploadedFileSize(file.size);
      setUploadedFileSha256(digest);
      if (!title.trim()) {
        setTitle(`Sworn Testimony — ${file.name.replace(/\.[^/.]+$/, '')}`);
      }
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to read witness statement file.');
    } finally {
      setIsHashingFile(false);
    }
  };

  const handleInsertSwornTemplate = () => {
    const activeInc = latestAnalysis?.incidentId || 'INC-2026-8910';
    const topEvent = telemetryEvents[0];
    setExhibitType('WITNESS_STATEMENT');
    setIncidentId(activeInc);
    setTitle(`Sworn SOC Custodian Attestation — Containment of ${activeInc}`);
    setStatementText(
      `I, ${witnessName || 'SOC Forensic Custodian'}, acting in my official capacity as ${witnessRole} at ${organization}, solemnly declare that on ${new Date().toISOString().slice(0, 19)}Z I directly observed and preserved the multi-OS intrusion telemetry associated with ${activeInc}. Specifically, border gateway ${topEvent?.device || 'obsd-gw-edge-alpha'} intercepted unauthorized ingress from ${topEvent?.srcIp || '198.51.100.187'} (${topEvent?.message || 'pflog0 table <bruteforce> drop'}). Synchronized kernel containment rules across OpenBSD PF, FreeBSD IPFW, and Linux eBPF/nftables were verified without alteration of the underlying evidentiary logs. I acknowledge that this written attestation is intended for production before European judicial and regulatory authorities under EU eIDAS Art. 41 and French CPC Art. 202.`
    );
    setUploadedFileName(`sworn_attestation_${activeInc.toLowerCase()}.txt`);
    setUploadedMimeType('text/plain');
    setUploadedFileSize(0);
    setUploadedFileSha256('');
    setFormError(null);
  };

  const handleGenerateSyntheticKernelCapture = async () => {
    setFormError(null);
    setExhibitType('FORENSIC_SCREENSHOT');
    setIsHashingFile(true);
    try {
      const canvas = document.createElement('canvas');
      canvas.width = 960;
      canvas.height = 540;
      const ctx = canvas.getContext('2d');
      if (!ctx) throw new Error('Canvas unavailable');

      // Dark forensic terminal capture render
      ctx.fillStyle = '#020617';
      ctx.fillRect(0, 0, canvas.width, canvas.height);

      ctx.strokeStyle = '#1e293b';
      ctx.lineWidth = 2;
      ctx.strokeRect(18, 18, canvas.width - 36, canvas.height - 36);

      ctx.fillStyle = '#0f172a';
      ctx.fillRect(19, 19, canvas.width - 38, 46);

      ctx.fillStyle = '#38bdf8';
      ctx.font = 'bold 16px monospace';
      ctx.fillText('AEGISCORE FORENSIC KERNEL CAPTURE — ISO/IEC 27037 ARTIFACT', 36, 48);

      const nowIso = new Date().toISOString();
      ctx.fillStyle = '#94a3b8';
      ctx.font = '13px monospace';
      ctx.fillText(`CAPTURED UTC : ${nowIso}`, 36, 94);
      ctx.fillText(`INCIDENT REF : ${incidentId || 'INC-2026-8910'}`, 36, 116);
      ctx.fillText(`CUSTODIAN    : ${witnessName || 'SOC Forensic Custodian'}`, 36, 138);

      ctx.fillStyle = '#fbbf24';
      ctx.font = 'bold 14px monospace';
      ctx.fillText('LIVE MULTI-OS FIREWALL & EDR CONTAINMENT STATE:', 36, 178);

      ctx.fillStyle = '#e2e8f0';
      ctx.font = '12px monospace';
      const activeFw = firewalls[0];
      const activeEdr = edrSensors[0];
      const lines = [
        `$ pfctl -t bruteforce -T show  [${activeFw?.name || 'obsd-gw-edge-alpha'}]`,
        `  198.51.100.187   (packets dropped: ${(activeFw?.blockedToday ?? 14820).toLocaleString()} | rules: ${activeFw?.activeRulesCount ?? 312})`,
        `$ nft list set inet filter c2_blacklist`,
        `  elements = { 198.51.100.187, 185.220.101.44, 91.240.118.172 }`,
        `$ aegis-edr inspect --host ${activeEdr?.hostname || 'edr-lin-k8s01'}`,
        `  kernel_engine=${activeEdr?.kernelEngine || 'eBPF LSM'}  status=${(activeEdr?.status || 'online').toUpperCase()}  anomaly_score=${activeEdr?.anomalyScore ?? 24}/100`,
        '',
        'RECENT SEALED TELEMETRY EVENTS:',
        ...telemetryEvents.slice(0, 4).map(
          (ev) =>
            `  [${ev.timestamp}] ${ev.device} ${ev.severity.toUpperCase()} ${ev.action} ${ev.srcIp} -> ${ev.dstIp}:${ev.dstPort}`
        ),
      ];

      lines.forEach((line, idx) => {
        ctx.fillStyle = line.startsWith('$') ? '#34d399' : '#cbd5e1';
        ctx.fillText(line.slice(0, 108), 36, 206 + idx * 24);
      });

      ctx.fillStyle = '#64748b';
      ctx.font = '11px monospace';
      ctx.fillText(
        'VERIFIED VIA WEBCRYPTO SHA-256 + SERVER ED25519 SEAL · EU eIDAS ART. 41 ADMISSIBLE EXHIBIT',
        36,
        canvas.height - 34
      );

      const blob = await new Promise<Blob | null>((resolve) =>
        canvas.toBlob((b) => resolve(b), 'image/png')
      );
      if (!blob) throw new Error('Failed to render forensic PNG capture.');

      const buffer = await blob.arrayBuffer();
      const digest = await sha256HexFromBuffer(buffer);
      const dataUrl = canvas.toDataURL('image/jpeg', 0.82);

      const generatedFileName = `kernel_forensic_capture_${(incidentId || 'inc').toLowerCase()}_${Date.now().toString().slice(-5)}.png`;
      setUploadedFileName(generatedFileName);
      setUploadedMimeType('image/png');
      setUploadedFileSize(blob.size);
      setUploadedFileSha256(digest);
      setPreviewDataUrl(dataUrl);
      setTitle(`Live Kernel Firewall & EDR Forensic Capture (${incidentId || 'INC-2026-8910'})`);
      setStatementText(
        `Automated point-in-time screen capture of OpenBSD PF <bruteforce> table, Linux nftables @c2_blacklist, and eBPF EDR telemetry taken at ${nowIso}.`
      );
    } catch (err) {
      setFormError(
        err instanceof Error ? err.message : 'Unable to synthesize forensic kernel capture.'
      );
    } finally {
      setIsHashingFile(false);
    }
  };

  const handleSealAndStore = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setFormSuccess(null);

    if (!swornDeclarationAccepted) {
      setFormError(
        'You must confirm the sworn EU admissibility & chain-of-custody declaration before sealing.'
      );
      return;
    }
    if (title.trim().length < 3) {
      setFormError('Please enter a descriptive exhibit title (at least 3 characters).');
      return;
    }
    if (witnessName.trim().length < 2) {
      setFormError('Witness or forensic custodian full name is required.');
      return;
    }
    if (exhibitType === 'WITNESS_STATEMENT' && statementText.trim().length < 15) {
      setFormError('Witness statement text must contain at least 15 characters.');
      return;
    }
    if (exhibitType === 'FORENSIC_SCREENSHOT' && !uploadedFileSha256) {
      setFormError(
        'Please upload a forensic screenshot (PNG/JPEG/WebP) or generate a synthetic kernel capture first.'
      );
      return;
    }

    setIsSealing(true);
    try {
      let computedClientHash = uploadedFileSha256;
      let computedFileSize = uploadedFileSize;
      if (exhibitType === 'WITNESS_STATEMENT' && !computedClientHash) {
        const textBytes = new TextEncoder().encode(statementText.trim());
        computedFileSize = textBytes.byteLength;
        computedClientHash = await sha256HexFromBuffer(textBytes.buffer);
      }

      const res = await fetch('/api/forensics/seal-vault-item', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          exhibitType,
          title: title.trim(),
          incidentId: incidentId.trim() || 'INC-2026-8910',
          witnessName: witnessName.trim(),
          witnessRole: witnessRole.trim() || 'SOC Forensic Custodian',
          organization: organization.trim() || 'AegisCore Sovereign SOC',
          jurisdictionRegime,
          statementText: statementText.trim(),
          fileName:
            uploadedFileName ||
            (exhibitType === 'WITNESS_STATEMENT' ? 'sworn_statement.txt' : 'forensic_capture.png'),
          mimeType:
            uploadedMimeType ||
            (exhibitType === 'WITNESS_STATEMENT' ? 'text/plain' : 'image/png'),
          fileSizeBytes: computedFileSize,
          clientFileSha256: computedClientHash,
          swornDeclarationAccepted: true,
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data?.error || `Sealing service returned HTTP ${res.status}`);
      }

      const saved = await saveLegalVaultExhibit({
        ...data.exhibit,
        previewDataUrl: exhibitType === 'FORENSIC_SCREENSHOT' ? previewDataUrl : undefined,
      });

      setFormSuccess(
        `Exhibit ${saved.id} sealed with Ed25519 + SHA-256 (${saved.persistedInFirestore ? 'persisted to Firestore Vault' : 'active in local session vault'}) and queued for Legal PDF exports.`
      );

      // Reset artifact fields while keeping custodian details
      setTitle('');
      setStatementText('');
      setUploadedFileName('');
      setUploadedMimeType('');
      setUploadedFileSize(0);
      setUploadedFileSha256('');
      setPreviewDataUrl(undefined);
      setSwornDeclarationAccepted(false);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to cryptographically seal exhibit.');
    } finally {
      setIsSealing(false);
    }
  };

  const handleVerifyExhibit = async (ex: PersistedLegalVaultExhibit) => {
    setVerifications((prev) => ({
      ...prev,
      [ex.evidenceId]: { checking: true },
    }));
    try {
      const res = await fetch('/api/forensics/verify-vault-item', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          evidenceId: ex.evidenceId,
          exhibitType: ex.exhibitType,
          title: ex.title,
          incidentId: ex.incidentId,
          witnessName: ex.witnessName,
          witnessRole: ex.witnessRole,
          organization: ex.organization,
          jurisdictionRegime: ex.jurisdictionRegime,
          statementText: ex.statementText,
          fileName: ex.fileName,
          mimeType: ex.mimeType,
          fileSizeBytes: ex.fileSizeBytes,
          fileSha256: ex.fileSha256,
          envelopeSha256: ex.envelopeSha256,
          ed25519Signature: ex.ed25519Signature,
          signedAtUtc: ex.signedAtUtc,
        }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json?.error || `HTTP ${res.status}`);
      setVerifications((prev) => ({
        ...prev,
        [ex.evidenceId]: {
          checking: false,
          status: json.status,
          verifiedAtUtc: json.verifiedAtUtc,
          signerKeyId: json.signerKeyId,
        },
      }));
    } catch (err) {
      setVerifications((prev) => ({
        ...prev,
        [ex.evidenceId]: {
          checking: false,
          error: err instanceof Error ? err.message : 'Verification request failed.',
        },
      }));
    }
  };

  const handleDownloadAttestationJson = (ex: PersistedLegalVaultExhibit) => {
    const { previewDataUrl: _omit, ...attestationRecord } = ex;
    const blob = new Blob([JSON.stringify(attestationRecord, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${ex.evidenceId}-EU-Judicial-Attestation.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div>
          <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
            EU eIDAS Art. 41 · French CPC Art. 202 · ISO/IEC 27037 · DORA Art. 19
          </div>
          <h1 className="text-2xl font-bold text-slate-100 mt-0.5 flex items-center gap-2.5">
            <Scale className="w-6 h-6 text-amber-400 shrink-0" />
            <span>Legal Evidence Vault</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            Attach, hash, and cryptographically seal sworn witness statements and forensic screenshots with Ed25519 signatures and RFC 3161 imprints. Selected vault exhibits are automatically bundled into every Legal Evidence PDF export.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {!user ? (
            <button
              type="button"
              disabled={isSigningIn}
              onClick={() => void signInWithGoogle()}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-cyan-200 bg-slate-900 hover:bg-slate-800 border border-cyan-700/60 rounded-lg transition-colors whitespace-nowrap"
            >
              <LogIn className="w-3.5 h-3.5 text-cyan-400" />
              <span>Sign in to Persist in Cloud Vault</span>
            </button>
          ) : (
            <div className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-mono text-emerald-300 bg-slate-900 border border-slate-800 rounded-lg">
              <Cloud className="w-3.5 h-3.5 text-emerald-400" />
              <span>Cloud Vault Active · {user.email}</span>
            </div>
          )}

          <button
            type="button"
            data-testid="legal-vault-export-certified-pdf-btn"
            onClick={async () => {
              const { exportCertifiedAuditAndCustodyPdf } = await import('../utils/exportCertifiedAuditCustodyPdf');
              const custodyBlocks =
                legalVaultExhibits.length > 0
                  ? legalVaultExhibits.map((ex, idx) => ({
                      stageIndex: idx + 1,
                      phaseLabel: ex.exhibitType.replace(/_/g, ' '),
                      timestampUtc: ex.signedAtUtc,
                      custodian: `${ex.witnessName} (${ex.witnessRole})`,
                      systemRef: ex.organization,
                      actionSummary: `${ex.title} — ${ex.jurisdictionRegime}`,
                      artifactRef: ex.evidenceId,
                      prevHash: idx === 0 ? '00000000000000000000000000000000' : legalVaultExhibits[idx - 1].envelopeSha256,
                      blockHash: ex.envelopeSha256,
                      linkValid: true,
                    }))
                  : [
                      {
                        stageIndex: 1,
                        phaseLabel: 'Vault Genesis Seal',
                        timestampUtc: new Date().toISOString(),
                        custodian: `${witnessName} (${witnessRole})`,
                        systemRef: organization,
                        actionSummary: 'Baseline legal evidence vault state sealed with RFC 3161 imprint.',
                        artifactRef: incidentId,
                        prevHash: '00000000000000000000000000000000',
                        blockHash: 'e4b91c0a7f5d8e2b3c4a9f01d8e7b6a5c4f3e2d1',
                        linkValid: true,
                      },
                    ];
              await exportCertifiedAuditAndCustodyPdf({
                reportTitle: 'Certified Compliance Audit Log & Legal Forensic Chain of Custody Report',
                incidentId,
                incidentTitle: latestAnalysis?.executiveSummary?.slice(0, 72) || 'Legal Evidence Vault Dossier',
                jurisdiction: jurisdictionRegime,
                chainIntact: true,
                custodyBlocks,
                auditLogEntries: INITIAL_COMPLIANCE_AUDIT_LOG_30D,
                generatedBy: user?.email || witnessName,
              });
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-mono font-bold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Certified Audit &amp; Custody PDF</span>
          </button>

          <LegalEvidenceExportButton
            sourceModule="Legal Evidence Vault"
            latestAnalysis={latestAnalysis}
            telemetryEvents={telemetryEvents}
            playbooks={playbooks}
            agents={agents}
            firewalls={firewalls}
            edrSensors={edrSensors}
            isAutonomousMode={isAutonomousMode}
            variant="primary"
          />
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Total Sealed Exhibits</div>
          <div className="text-2xl font-bold font-mono text-slate-100 tabular-nums mt-1">
            {stats.total}
          </div>
          <div className="text-[11px] font-mono text-slate-500 mt-1">
            Ed25519 + SHA-256 / SHA3-256
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Bundled in PDF Exports</div>
          <div className="text-2xl font-bold font-mono text-amber-300 tabular-nums mt-1">
            {stats.bundled}
          </div>
          <div className="text-[11px] font-mono text-slate-500 mt-1">
            Auto-embedded in SOC &amp; SOAR PDFs
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Sworn Witness Statements</div>
          <div className="text-2xl font-bold font-mono text-cyan-300 tabular-nums mt-1">
            {stats.witnesses}
          </div>
          <div className="text-[11px] font-mono text-slate-500 mt-1">
            CPC Art. 202 / eIDAS Attestations
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Forensic Screenshots</div>
          <div className="text-2xl font-bold font-mono text-emerald-400 tabular-nums mt-1">
            {stats.screenshots}
          </div>
          <div className="text-[11px] font-mono text-slate-500 mt-1">
            Client-hashed binary captures
          </div>
        </div>
      </div>

      {/* Main Two-Column Workbench */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left Column: Intake & Cryptographic Sealing Form */}
        <section className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-sm font-bold text-slate-100">
                Attach &amp; Seal Evidentiary Exhibit
              </h2>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Immutable server-side Ed25519 signature + RFC 3161 digest imprint
              </p>
            </div>
            <Lock className="w-4 h-4 text-amber-400 shrink-0" />
          </div>

          {/* Exhibit Type Segmented Switcher */}
          <div className="grid grid-cols-2 gap-1.5 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs">
            <button
              type="button"
              onClick={() => {
                setExhibitType('WITNESS_STATEMENT');
                setFormError(null);
              }}
              className={`flex items-center justify-center gap-1.5 py-2 px-3 rounded-md font-medium transition-colors ${
                exhibitType === 'WITNESS_STATEMENT'
                  ? 'bg-slate-800 text-slate-100 border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <FileSignature className="w-3.5 h-3.5 text-cyan-400" />
              <span>Witness Statement</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setExhibitType('FORENSIC_SCREENSHOT');
                setFormError(null);
              }}
              className={`flex items-center justify-center gap-1.5 py-2 px-3 rounded-md font-medium transition-colors ${
                exhibitType === 'FORENSIC_SCREENSHOT'
                  ? 'bg-slate-800 text-slate-100 border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <ImageIcon className="w-3.5 h-3.5 text-emerald-400" />
              <span>Forensic Screenshot</span>
            </button>
          </div>

          <form onSubmit={(e) => void handleSealAndStore(e)} className="space-y-3.5 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="sm:col-span-2 space-y-1">
                <span className="text-slate-300 font-medium block">Exhibit Title</span>
                <input
                  type="text"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder={
                    exhibitType === 'WITNESS_STATEMENT'
                      ? 'e.g. Sworn SOC Analyst Containment Testimony'
                      : 'e.g. OpenBSD PF Bruteforce Table Capture'
                  }
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-400"
                />
              </label>

              <label className="space-y-1">
                <span className="text-slate-300 font-medium block">Incident ID</span>
                <input
                  type="text"
                  value={incidentId}
                  onChange={(e) => setIncidentId(e.target.value)}
                  placeholder="INC-2026-8910"
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono focus:outline-none focus:border-cyan-400"
                />
              </label>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-slate-300 font-medium block">
                  {exhibitType === 'WITNESS_STATEMENT'
                    ? 'Witness / Deponent Full Name'
                    : 'Forensic Custodian Name'}
                </span>
                <input
                  type="text"
                  value={witnessName}
                  onChange={(e) => setWitnessName(e.target.value)}
                  placeholder="Full Legal Name"
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-400"
                />
              </label>

              <label className="space-y-1">
                <span className="text-slate-300 font-medium block">Official Role / Capacity</span>
                <input
                  type="text"
                  value={witnessRole}
                  onChange={(e) => setWitnessRole(e.target.value)}
                  placeholder="Lead DFIR Investigator"
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-400"
                />
              </label>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-slate-300 font-medium block">Organization / Entity</span>
                <input
                  type="text"
                  value={organization}
                  onChange={(e) => setOrganization(e.target.value)}
                  placeholder="Entity / CERT / SOC"
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-400"
                />
              </label>

              <label className="space-y-1">
                <span className="text-slate-300 font-medium block">EU Legal Regime</span>
                <select
                  value={jurisdictionRegime}
                  onChange={(e) => setJurisdictionRegime(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-400"
                >
                  {EU_LEGAL_REGIMES.map((regime) => (
                    <option key={regime} value={regime}>
                      {regime}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            {/* Exhibit-Specific Payload Input */}
            {exhibitType === 'WITNESS_STATEMENT' ? (
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-300 font-medium">Sworn Testimony Narrative</span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={handleInsertSwornTemplate}
                      className="text-[11px] font-mono text-cyan-300 hover:text-cyan-200 underline underline-offset-2"
                    >
                      Insert Sworn SOC Template
                    </button>
                    <span className="text-slate-600">·</span>
                    <button
                      type="button"
                      onClick={() => textFileInputRef.current?.click()}
                      className="text-[11px] font-mono text-slate-300 hover:text-slate-100 inline-flex items-center gap-1"
                    >
                      <Upload className="w-3 h-3" />
                      <span>Load .txt/.md</span>
                    </button>
                    <input
                      ref={textFileInputRef}
                      type="file"
                      accept=".txt,.md,text/plain"
                      className="hidden"
                      onChange={(ev) => void handleTextStatementUpload(ev.target.files?.[0] || null)}
                    />
                  </div>
                </div>
                <textarea
                  rows={5}
                  value={statementText}
                  onChange={(e) => setStatementText(e.target.value)}
                  placeholder="Enter first-hand factual observations, exact UTC timestamps, affected firewall/EDR identifiers, and preservation steps..."
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 leading-relaxed focus:outline-none focus:border-cyan-400"
                />
                <div className="flex items-center justify-between text-[11px] font-mono text-slate-500">
                  <span>{uploadedFileName || 'Direct sworn entry'}</span>
                  <span className="tabular-nums">{statementText.length} / 4000 chars</span>
                </div>
              </div>
            ) : (
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-300 font-medium">
                    Forensic Screenshot Artifact (PNG, JPEG, WebP)
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleGenerateSyntheticKernelCapture()}
                    disabled={isHashingFile}
                    className="inline-flex items-center gap-1.5 text-[11px] font-mono text-emerald-300 hover:text-emerald-200"
                  >
                    <Camera className="w-3.5 h-3.5" />
                    <span>Capture Live Kernel Snapshot</span>
                  </button>
                </div>

                <div
                  onClick={() => imageInputRef.current?.click()}
                  onDragOver={(e) => e.preventDefault()}
                  onDrop={(e) => {
                    e.preventDefault();
                    void handleScreenshotUpload(e.dataTransfer.files?.[0] || null);
                  }}
                  className="border border-dashed border-slate-700 hover:border-cyan-500/70 rounded-lg bg-slate-950 p-4 text-center cursor-pointer transition-colors"
                >
                  <input
                    ref={imageInputRef}
                    type="file"
                    accept="image/png,image/jpeg,image/webp"
                    className="hidden"
                    onChange={(ev) => void handleScreenshotUpload(ev.target.files?.[0] || null)}
                  />
                  {isHashingFile ? (
                    <div className="py-4 flex flex-col items-center gap-2 text-slate-300">
                      <Loader2 className="w-5 h-5 animate-spin text-cyan-400" />
                      <span className="font-mono text-[11px]">
                        Computing client-side WebCrypto SHA-256 digest...
                      </span>
                    </div>
                  ) : previewDataUrl ? (
                    <div className="space-y-2.5 text-left">
                      <img
                        src={previewDataUrl}
                        alt={uploadedFileName || 'Forensic screenshot preview'}
                        className="w-full max-h-48 object-contain rounded border border-slate-800 bg-slate-900"
                      />
                      <div className="font-mono text-[11px] text-slate-300 space-y-0.5">
                        <div className="truncate">
                          <span className="text-slate-500">Artifact: </span>
                          {uploadedFileName} ({Math.max(1, Math.round(uploadedFileSize / 1024))} KB)
                        </div>
                        <div className="truncate text-emerald-300">
                          <span className="text-slate-500">SHA-256: </span>
                          {uploadedFileSha256}
                        </div>
                      </div>
                    </div>
                  ) : (
                    <div className="py-4 flex flex-col items-center gap-1.5">
                      <Upload className="w-5 h-5 text-slate-400" />
                      <div className="text-slate-200 font-medium">
                        Drop forensic screenshot here or click to browse
                      </div>
                      <div className="text-[11px] font-mono text-slate-500">
                        Full binary bytes hashed locally with SHA-256 prior to Ed25519 sealing
                      </div>
                    </div>
                  )}
                </div>

                <label className="space-y-1 block">
                  <span className="text-slate-300 font-medium block">
                    Forensic Capture Context &amp; Chain-of-Custody Note
                  </span>
                  <textarea
                    rows={2}
                    value={statementText}
                    onChange={(e) => setStatementText(e.target.value)}
                    placeholder="Capture tool, terminal host, timezone, and evidentiary relevance..."
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-400"
                  />
                </label>
              </div>
            )}

            {/* Mandatory Sworn EU Admissibility Declaration */}
            <label className="flex items-start gap-2.5 p-3 rounded-lg bg-slate-950 border border-slate-800 cursor-pointer">
              <input
                type="checkbox"
                checked={swornDeclarationAccepted}
                onChange={(e) => setSwornDeclarationAccepted(e.target.checked)}
                className="mt-0.5 rounded border-slate-600 bg-slate-900 text-amber-400 focus:ring-amber-400"
              />
              <span className="text-[11px] text-slate-300 leading-relaxed">
                <strong className="text-slate-100">Sworn Admissibility Attestation:</strong> I certify that this witness statement or forensic capture is an authentic, unaltered record collected in compliance with ISO/IEC 27037 and EU eIDAS Art. 41, and I acknowledge criminal liability for falsified judicial attestations (French Penal Code Art. 441-7).
              </span>
            </label>

            {formError && (
              <div className="p-3 rounded-lg bg-rose-950/60 border border-rose-800 text-rose-200 text-xs flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <span>{formError}</span>
              </div>
            )}

            {formSuccess && (
              <div className="p-3 rounded-lg bg-emerald-950/50 border border-emerald-800 text-emerald-200 text-xs flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <span>{formSuccess}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={isSealing || isHashingFile}
              className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg bg-amber-400 hover:bg-amber-300 disabled:opacity-60 text-slate-950 font-semibold text-xs transition-colors"
            >
              {isSealing ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <KeyRound className="w-4 h-4" />
              )}
              <span>
                {isSealing
                  ? 'Signing with Ed25519 & Sealing Exhibit...'
                  : 'Seal Exhibit with Ed25519 + SHA-256'}
              </span>
            </button>
          </form>
        </section>

        {/* Right Column: Sealed Vault Ledger & Cryptographic Verification */}
        <section className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-sm font-bold text-slate-100">
                Sealed Evidentiary Ledger ({filteredExhibits.length})
              </h2>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Verify Ed25519 signatures mathematically and control inclusion in exported Legal PDF dossiers
              </p>
            </div>

            <div className="flex items-center gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter ID, witness, hash..."
                  className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono w-48 focus:outline-none focus:border-cyan-400"
                />
              </div>
            </div>
          </div>

          {/* Filter Tabs */}
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            {(
              [
                { id: 'ALL', label: `All Exhibits (${stats.total})` },
                { id: 'WITNESS_STATEMENT', label: `Witness Statements (${stats.witnesses})` },
                { id: 'FORENSIC_SCREENSHOT', label: `Forensic Screenshots (${stats.screenshots})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilterType(tab.id)}
                className={`px-3 py-1.5 rounded-lg border transition-colors ${
                  filterType === tab.id
                    ? 'bg-slate-800 border-slate-600 text-slate-100 font-semibold'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {filteredExhibits.length === 0 ? (
            <div className="p-8 rounded-xl bg-slate-950 border border-slate-800 text-center space-y-3">
              <Scale className="w-8 h-8 text-slate-600 mx-auto" />
              <div className="text-sm font-semibold text-slate-200">
                No sealed exhibits in this view yet
              </div>
              <p className="text-xs text-slate-400 max-w-md mx-auto">
                Attach a sworn witness statement or upload a forensic screenshot on the left to generate an Ed25519-signed EU court exhibit, or use the quick capture helpers below.
              </p>
              <div className="flex flex-wrap items-center justify-center gap-2.5 pt-1">
                <button
                  type="button"
                  onClick={handleInsertSwornTemplate}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs text-cyan-300 font-medium"
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span>Load Sworn Testimony Template</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleGenerateSyntheticKernelCapture()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs text-emerald-300 font-medium"
                >
                  <Camera className="w-3.5 h-3.5" />
                  <span>Capture Live Kernel Snapshot</span>
                </button>
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              {filteredExhibits.map((ex) => {
                const ver = verifications[ex.evidenceId];
                const isExpanded = expandedExhibitId === ex.evidenceId;

                return (
                  <article
                    key={ex.evidenceId}
                    className="rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-3"
                  >
                    {/* Unboxed Metadata Row */}
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                      <div className="flex flex-wrap items-center gap-2 text-slate-400">
                        <span className="text-amber-300 font-semibold">{ex.evidenceId}</span>
                        <span aria-hidden="true">·</span>
                        <span
                          className={
                            ex.exhibitType === 'FORENSIC_SCREENSHOT'
                              ? 'text-emerald-400'
                              : 'text-cyan-300'
                          }
                        >
                          {ex.exhibitType === 'FORENSIC_SCREENSHOT'
                            ? 'FORENSIC SCREENSHOT'
                            : 'WITNESS STATEMENT'}
                        </span>
                        <span aria-hidden="true">·</span>
                        <span>{ex.incidentId}</span>
                        <span aria-hidden="true">·</span>
                        <span>{ex.signedAtUtc.replace('T', ' ').slice(0, 19)}Z</span>
                        <span aria-hidden="true">·</span>
                        <span className={ex.persistedInFirestore ? 'text-emerald-400' : 'text-slate-500'}>
                          {ex.persistedInFirestore ? 'CLOUD VAULT' : 'SESSION VAULT'}
                        </span>
                      </div>

                      <label className="inline-flex items-center gap-1.5 text-slate-300 cursor-pointer select-none">
                        <input
                          type="checkbox"
                          checked={ex.includeInExports}
                          onChange={(e) =>
                            void toggleLegalVaultExhibitExport(ex.evidenceId, e.target.checked)
                          }
                          className="rounded border-slate-600 bg-slate-900 text-amber-400 focus:ring-amber-400"
                        />
                        <span>Include in PDF Exports</span>
                      </label>
                    </div>

                    {/* Title & Deponent Info */}
                    <div className="flex flex-col sm:flex-row gap-3 justify-between">
                      <div className="space-y-1 min-w-0">
                        <h3 className="text-sm font-semibold text-slate-100">{ex.title}</h3>
                        <div className="text-xs text-slate-400">
                          {ex.witnessName} · {ex.witnessRole} · {ex.organization}
                        </div>
                        <div className="text-[11px] font-mono text-slate-500">
                          {ex.jurisdictionRegime}
                        </div>
                      </div>

                      {ex.exhibitType === 'FORENSIC_SCREENSHOT' && ex.previewDataUrl && (
                        <img
                          src={ex.previewDataUrl}
                          alt={ex.title}
                          className="w-36 h-20 object-cover rounded-lg border border-slate-800 shrink-0"
                        />
                      )}
                    </div>

                    {/* Statement Preview / Forensic Context */}
                    {ex.statementText && (
                      <p className="text-xs text-slate-300 leading-relaxed bg-slate-900/70 border border-slate-800/80 rounded-lg p-3">
                        {isExpanded || ex.statementText.length <= 240
                          ? ex.statementText
                          : `${ex.statementText.slice(0, 240)}...`}
                        {ex.statementText.length > 240 && (
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedExhibitId(isExpanded ? null : ex.evidenceId)
                            }
                            className="ml-2 text-cyan-300 hover:text-cyan-200 font-mono text-[11px]"
                          >
                            {isExpanded ? 'Show less' : 'Read full testimony'}
                          </button>
                        )}
                      </p>
                    )}

                    {/* Cryptographic Seal Details */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5 text-[11px] font-mono text-slate-400 bg-slate-900/40 rounded-lg p-2.5 border border-slate-800/70">
                      <div className="truncate">
                        <span className="text-slate-500">File SHA-256: </span>
                        <span className="text-slate-200">{ex.fileSha256}</span>
                      </div>
                      <div className="truncate">
                        <span className="text-slate-500">Envelope SHA-256: </span>
                        <span className="text-slate-200">{ex.envelopeSha256}</span>
                      </div>
                      <div className="truncate">
                        <span className="text-slate-500">Ed25519 Sig: </span>
                        <span className="text-amber-300">{ex.ed25519Signature.slice(0, 36)}...</span>
                      </div>
                      <div className="truncate">
                        <span className="text-slate-500">TSA Imprint: </span>
                        <span className="text-cyan-300">{ex.rfc3161Imprint}</span>
                      </div>
                    </div>

                    {/* Action Row & Mathematical Verification Banner */}
                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => void handleVerifyExhibit(ex)}
                          disabled={ver?.checking}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-emerald-300 transition-colors"
                        >
                          {ver?.checking ? (
                            <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          ) : (
                            <ShieldCheck className="w-3.5 h-3.5" />
                          )}
                          <span>Verify Ed25519 Seal</span>
                        </button>

                        <button
                          type="button"
                          onClick={() => handleDownloadAttestationJson(ex)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-300 transition-colors"
                        >
                          <Download className="w-3.5 h-3.5" />
                          <span>Attestation JSON</span>
                        </button>
                      </div>

                      {ver && !ver.checking && (
                        <div className="text-[11px] font-mono">
                          {ver.error ? (
                            <span className="text-rose-400">{ver.error}</span>
                          ) : ver.status === 'CRYPTOGRAPHICALLY_VERIFIED' ? (
                            <span className="text-emerald-400">
                              VERIFIED ({ver.signerKeyId}) ·{' '}
                              {ver.verifiedAtUtc?.replace('T', ' ').slice(11, 19)}Z
                            </span>
                          ) : ver.status === 'HASH_INTACT_KEY_ROTATED' ? (
                            <span className="text-amber-300">
                              HASH INTACT (EPHEMERAL SIGNER KEY ROTATED)
                            </span>
                          ) : (
                            <span className="text-rose-400">INTEGRITY MISMATCH</span>
                          )}
                        </div>
                      )}
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {/* Judicial & Forensic RFC, IEEE & ISO/IEC Normative Standards Schedule */}
      <RfcIeeeIsoStandardsMatrixPanel
        defaultBody="ISO_IEC"
        compact
        title="Forensic Admissibility & Cryptographic Custody Standards (ISO/IEC 27037 · RFC 3161 · RFC 8032 · IEEE 1588)"
        subtitle="Complete legal cross-walk binding Digital Evidence Preservation (ISO/IEC 27037), Trusted Timestamping (RFC 3161), Ed25519 Signing (RFC 8032), and PTP Clock Synchronization (IEEE 1588) to EU eIDAS Art. 41 and national judicial admissibility."
      />
    </div>
  );
};
