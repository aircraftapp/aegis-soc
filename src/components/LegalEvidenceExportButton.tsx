import React, { useState } from 'react';
import {
  Scale,
  Download,
  ShieldCheck,
  X,
  CheckCircle2,
  Copy,
  Check,
  AlertTriangle,
  Loader2,
  Lock,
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
  generateSignedLegalEvidencePdf,
  LegalEvidencePdfResult,
} from '../utils/legalEvidencePdf';
import { useFirebase } from '../context/FirebaseContext';

interface LegalEvidenceExportButtonProps {
  sourceModule: 'SOC Overview' | 'AI Agent SOAR Center' | 'Legal Evidence Vault';
  latestAnalysis: IncidentAnalysisResult | null;
  telemetryEvents: TelemetryEvent[];
  playbooks?: SoarPlaybook[];
  activePlaybookId?: string;
  agents?: AiAgentStatus[];
  firewalls?: FirewallNode[];
  edrSensors?: EdrSensor[];
  isAutonomousMode?: boolean;
  variant?: 'primary' | 'secondary' | 'compact';
  className?: string;
}

const JURISDICTION_STANDARDS = [
  'EU DORA Art. 19 · ISO/IEC 27037 · eIDAS RFC 3161 Ready',
  'French Code de Procédure Pénale · ANSSI Forensic Standard',
  'NIST SP 800-86 · US Federal Rules of Evidence 901(b)(9)',
  'UK PACE / ISO 27037 · NCSC Forensic Chain-of-Custody',
];

export const LegalEvidenceExportButton: React.FC<LegalEvidenceExportButtonProps> = ({
  sourceModule,
  latestAnalysis,
  telemetryEvents,
  playbooks = [],
  activePlaybookId,
  agents = [],
  firewalls = [],
  edrSensors = [],
  isAutonomousMode = true,
  variant = 'primary',
  className = '',
}) => {
  const { user, legalVaultExhibits } = useFirebase();
  const [isOpen, setIsOpen] = useState(false);
  const [caseReference, setCaseReference] = useState(
    `LEGAL-${latestAnalysis?.incidentId || 'INC-2026-8910'}`
  );
  const [custodianName, setCustodianName] = useState(
    user?.displayName || 'Chief Information Security Officer / SOC Lead'
  );
  const [custodianEmail, setCustodianEmail] = useState(
    user?.email || 'ciso-forensics@aegiscore.eu'
  );
  const [jurisdictionStandard, setJurisdictionStandard] = useState(JURISDICTION_STANDARDS[0]);
  const [isGenerating, setIsGenerating] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<LegalEvidencePdfResult | null>(null);
  const [copiedReceipt, setCopiedReceipt] = useState(false);

  const incidentLogsCount = Math.min(telemetryEvents.length, 45);
  const aiRationalesCount =
    (latestAnalysis?.mitreAttacks.length || 0) +
    (latestAnalysis?.predictiveBehaviorModel.behavioralAnomalies.length || 0) +
    agents.length;
  const automatedActionsCount =
    (latestAnalysis ? 4 : 0) + playbooks.reduce((sum, pb) => sum + pb.steps.length, 0);
  const includedVaultExhibits = legalVaultExhibits.filter((ex) => ex.includeInExports);
  const includedWitnessCount = includedVaultExhibits.filter(
    (ex) => ex.exhibitType === 'WITNESS_STATEMENT'
  ).length;
  const includedScreenshotCount = includedVaultExhibits.filter(
    (ex) => ex.exhibitType === 'FORENSIC_SCREENSHOT'
  ).length;

  const handleSignAndExport = async () => {
    setIsGenerating(true);
    setErrorMsg(null);
    try {
      const pdfResult = await generateSignedLegalEvidencePdf({
        sourceModule,
        caseReference: caseReference.trim() || `LEGAL-${latestAnalysis?.incidentId || 'INC-2026'}`,
        custodianName: custodianName.trim() || 'SOC Forensic Custodian',
        custodianEmail: custodianEmail.trim() || 'soc-forensics@aegiscore.eu',
        jurisdictionStandard,
        isAutonomousMode,
        latestAnalysis,
        telemetryEvents,
        playbooks,
        activePlaybookId,
        agents,
        firewalls,
        edrSensors,
        vaultExhibits: includedVaultExhibits,
      });
      setResult(pdfResult);
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Failed to sign and generate the Legal Evidence PDF audit trail.'
      );
    } finally {
      setIsGenerating(false);
    }
  };

  const handleCopyAttestationReceipt = () => {
    if (!result) return;
    navigator.clipboard.writeText(JSON.stringify(result.attestation, null, 2));
    setCopiedReceipt(true);
    setTimeout(() => setCopiedReceipt(false), 2000);
  };

  const buttonClasses =
    variant === 'primary'
      ? 'inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-amber-100 bg-amber-950/80 hover:bg-amber-900/80 border border-amber-600/70 rounded-lg transition-colors whitespace-nowrap shrink-0'
      : variant === 'compact'
        ? 'inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-amber-200 bg-slate-800 hover:bg-slate-700 border border-amber-700/60 rounded-lg transition-colors whitespace-nowrap shrink-0'
        : 'inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-amber-200 bg-slate-900 hover:bg-slate-800 border border-amber-700/70 rounded-lg transition-colors whitespace-nowrap shrink-0';

  return (
    <>
      <button
        type="button"
        onClick={() => {
          setErrorMsg(null);
          setIsOpen(true);
        }}
        className={`${buttonClasses} ${className}`}
      >
        <Scale className="w-3.5 h-3.5 text-amber-400 shrink-0" />
        <span>Legal Evidence Export</span>
      </button>

      {isOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="legal-evidence-modal-title"
        >
          <div className="w-full max-w-2xl bg-slate-900 border border-slate-700 rounded-xl shadow-2xl overflow-hidden">
            {/* Modal Header */}
            <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-slate-800">
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-xs font-mono text-slate-400">
                  <span className="text-amber-400 font-semibold">{sourceModule}</span>
                  <span aria-hidden="true">·</span>
                  <span>Ed25519 + SHA-256 / SHA3-256 Sealed PDF</span>
                </div>
                <h2
                  id="legal-evidence-modal-title"
                  className="text-base font-bold text-slate-100 flex items-center gap-2"
                >
                  <Scale className="w-4 h-4 text-amber-400 shrink-0" />
                  <span>Legal Evidence Export — Signed Forensic PDF Audit Trail</span>
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setIsOpen(false)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition-colors"
                aria-label="Close legal evidence export modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-5 space-y-4 max-h-[75vh] overflow-y-auto">
              {/* Evidence Scope Manifest Summary */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono">
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[11px] text-slate-400">Incident Logs</div>
                  <div className="text-lg font-bold text-slate-100 tabular-nums mt-0.5">
                    {incidentLogsCount}
                  </div>
                  <div className="text-[10px] text-slate-500">Chronological records</div>
                </div>
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[11px] text-slate-400">AI Rationales</div>
                  <div className="text-lg font-bold text-cyan-300 tabular-nums mt-0.5">
                    {aiRationalesCount}
                  </div>
                  <div className="text-[10px] text-slate-500">MITRE, Z-Score &amp; Agents</div>
                </div>
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[11px] text-slate-400">Automated Actions</div>
                  <div className="text-lg font-bold text-emerald-400 tabular-nums mt-0.5">
                    {automatedActionsCount}
                  </div>
                  <div className="text-[10px] text-slate-500">SOAR &amp; kernel rules</div>
                </div>
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[11px] text-slate-400">Vault Exhibits</div>
                  <div className="text-lg font-bold text-amber-300 tabular-nums mt-0.5">
                    {includedVaultExhibits.length}
                  </div>
                  <div className="text-[10px] text-slate-500">
                    {includedWitnessCount} witness · {includedScreenshotCount} captures
                  </div>
                </div>
              </div>

              {includedVaultExhibits.length > 0 && (
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300">
                  <span className="text-amber-300 font-semibold">Attached Vault Exhibits: </span>
                  {includedVaultExhibits.slice(0, 3).map((ex) => ex.evidenceId).join(' · ')}
                  {includedVaultExhibits.length > 3 && ` · +${includedVaultExhibits.length - 3} more`}
                </div>
              )}

              {/* Legal Docket & Chain-of-Custody Metadata Inputs */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <label className="space-y-1">
                  <span className="text-slate-300 font-medium block">Case / Docket Reference</span>
                  <input
                    type="text"
                    value={caseReference}
                    onChange={(e) => setCaseReference(e.target.value)}
                    placeholder="e.g. TRIB-PAR-2026-8910"
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono focus:outline-none focus:border-cyan-400"
                  />
                </label>

                <label className="space-y-1">
                  <span className="text-slate-300 font-medium block">Forensic Custodian Name</span>
                  <input
                    type="text"
                    value={custodianName}
                    onChange={(e) => setCustodianName(e.target.value)}
                    placeholder="Lead SOC / CISO Officer"
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-400"
                  />
                </label>

                <label className="space-y-1">
                  <span className="text-slate-300 font-medium block">Custodian Official Email</span>
                  <input
                    type="email"
                    value={custodianEmail}
                    onChange={(e) => setCustodianEmail(e.target.value)}
                    placeholder="ciso@company.eu"
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono focus:outline-none focus:border-cyan-400"
                  />
                </label>

                <label className="space-y-1">
                  <span className="text-slate-300 font-medium block">Evidentiary &amp; Legal Standard</span>
                  <select
                    value={jurisdictionStandard}
                    onChange={(e) => setJurisdictionStandard(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-400"
                  >
                    {JURISDICTION_STANDARDS.map((std) => (
                      <option key={std} value={std}>
                        {std}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-400 flex items-start gap-2.5">
                <Lock className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <p className="leading-relaxed">
                  The server signs the canonical snapshot of incident logs, AI kill-chain &amp; Z-score rationales, and automated SOAR kernel commands using an <span className="text-slate-200 font-mono">Ed25519</span> private key with <span className="text-slate-200 font-mono">SHA-256</span> &amp; <span className="text-slate-200 font-mono">SHA3-256</span> digests, embedding the attestation seal and RFC 3161 imprint on every page of the exported PDF.
                </p>
              </div>

              {errorMsg && (
                <div className="p-3 rounded-lg bg-red-950/60 border border-red-800 text-red-200 text-xs flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
                  <span>{errorMsg}</span>
                </div>
              )}

              {/* Signed Receipt Verification Output */}
              {result && (
                <div className="p-3.5 rounded-lg bg-emerald-950/35 border border-emerald-800/80 space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-emerald-300 flex items-center gap-1.5">
                      <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                      <span>Signed PDF Generated &amp; Downloaded</span>
                    </span>
                    <button
                      type="button"
                      onClick={handleCopyAttestationReceipt}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-mono text-slate-200 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded transition-colors"
                    >
                      {copiedReceipt ? (
                        <Check className="w-3 h-3 text-emerald-400" />
                      ) : (
                        <Copy className="w-3 h-3 text-slate-400" />
                      )}
                      <span>{copiedReceipt ? 'Copied Receipt JSON' : 'Copy Attestation JSON'}</span>
                    </button>
                  </div>

                  <div className="grid grid-cols-1 gap-1 font-mono text-[11px] text-slate-300">
                    <div className="truncate">
                      <span className="text-slate-500">File: </span>
                      <span className="text-slate-100">{result.fileName}</span>
                    </div>
                    <div className="truncate">
                      <span className="text-slate-500">Seal ID: </span>
                      <span className="text-emerald-300">{result.attestation.sealId}</span>
                      <span className="text-slate-500"> · Key: </span>
                      <span className="text-cyan-300">{result.attestation.signerKeyId}</span>
                    </div>
                    <div className="truncate">
                      <span className="text-slate-500">SHA-256: </span>
                      <span className="text-slate-200">{result.attestation.sha256Digest}</span>
                    </div>
                    <div className="truncate">
                      <span className="text-slate-500">Ed25519 Sig: </span>
                      <span className="text-amber-300">
                        {result.attestation.ed25519SignatureBase64.slice(0, 56)}...
                      </span>
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Modal Footer */}
            <div className="flex items-center justify-between gap-3 px-5 py-3.5 border-t border-slate-800 bg-slate-950/60">
              <div className="text-[11px] text-slate-400 font-mono flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span>Includes incident logs, AI rationales &amp; automated SOAR actions</span>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => setIsOpen(false)}
                  className="px-3.5 py-2 text-xs font-medium text-slate-300 hover:text-slate-100 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap"
                >
                  Close
                </button>
                <button
                  type="button"
                  onClick={() => void handleSignAndExport()}
                  disabled={isGenerating}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-slate-950 bg-amber-400 hover:bg-amber-300 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap"
                >
                  {isGenerating ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Download className="w-3.5 h-3.5" />
                  )}
                  <span>
                    {isGenerating
                      ? 'Signing & Building PDF...'
                      : result
                        ? 'Re-Sign & Export PDF'
                        : 'Sign & Export Legal PDF'}
                  </span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
