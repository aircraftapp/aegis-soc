import React, { useEffect, useMemo, useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  KeyRound,
  Fingerprint,
  UserCheck,
  Clock,
  CheckCircle2,
  XCircle,
  Download,
  Lock,
  Radio,
  Send,
  AlertTriangle,
} from 'lucide-react';

type PamBroker = 'WALLIX Bastion' | 'Teleport Enterprise';
type BreakGlassStage = 'DRAFT' | 'OTP_PENDING' | 'AWAITING_APPROVER_1' | 'AWAITING_APPROVER_2' | 'ACTIVE_JIT' | 'REVOKED';

interface BreakGlassRequest {
  id: string;
  ticketRef: string;
  requester: string;
  targetEnclave: string;
  pamBroker: PamBroker;
  ttlMinutes: number;
  justification: string;
  stage: BreakGlassStage;
  rcdevsFactorUsed: string | null;
  rcdevsAttestationHash: string | null;
  approver1: { principal: string; fido2Signature: string; timestampUtc: string } | null;
  approver2: { principal: string; fido2Signature: string; timestampUtc: string } | null;
  jitTokenPreview: string | null;
  cisoAssistantSyncId: string | null;
  expiresAtMs: number | null;
  auditLog: { timestampUtc: string; actor: string; action: string; complianceTag: string }[];
}

const TARGET_ENCLAVES = [
  'OpenBSD 7.6 Core Border PF (Root Break-Glass)',
  'Open-Source HSM (Nitrokey NetHSM / CrypTech) Quorum Partition Admin',
  'WALLIX Bastion Emergency Vault Recovery',
  'Teleport Production K8s Control Plane (eu-west)',
  'OT/ICS Maritime Air-Lock Optical Diode Console',
];

const APPROVER_POOL = [
  'soc.lead.paris@aegiscore.eu (L3 SOC Duty Lead)',
  'ciso.director@aegiscore.eu (L4 CISO Four-Eyes)',
  'infra.vp.sec@aegiscore.eu (L4 Sovereign Infrastructure VP)',
  'dpo.compliance@aegiscore.eu (L3 GRC / DORA Auditor)',
];

function shortHash(seed: string): string {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i += 1) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(8, '0').toUpperCase();
}

export const BreakGlassPamApprovalWorkflow: React.FC = () => {
  const [requester, setRequester] = useState<string>('lead.netops@aegiscore.eu');
  const [targetEnclave, setTargetEnclave] = useState<string>(TARGET_ENCLAVES[0]);
  const [pamBroker, setPamBroker] = useState<PamBroker>('WALLIX Bastion');
  const [ttlMinutes, setTtlMinutes] = useState<number>(30);
  const [ticketRef, setTicketRef] = useState<string>('INC-2026-8841');
  const [justification, setJustification] = useState<string>(
    'Emergency BGP hijack & kernel eBPF XDP filter override during active P1 perimeter incident.'
  );

  const [otpInput, setOtpInput] = useState<string>('482916');
  const [selectedApprover1, setSelectedApprover1] = useState<string>(APPROVER_POOL[0]);
  const [selectedApprover2, setSelectedApprover2] = useState<string>(APPROVER_POOL[1]);
  const [sodWarning, setSodWarning] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  const [activeRequest, setActiveRequest] = useState<BreakGlassRequest>({
    id: 'BG-2026-041',
    ticketRef: 'INC-2026-8841',
    requester: 'lead.netops@aegiscore.eu',
    targetEnclave: TARGET_ENCLAVES[0],
    pamBroker: 'WALLIX Bastion',
    ttlMinutes: 30,
    justification: 'Emergency BGP hijack & kernel eBPF XDP filter override during active P1 perimeter incident.',
    stage: 'OTP_PENDING',
    rcdevsFactorUsed: null,
    rcdevsAttestationHash: null,
    approver1: null,
    approver2: null,
    jitTokenPreview: null,
    cisoAssistantSyncId: null,
    expiresAtMs: null,
    auditLog: [
      {
        timestampUtc: new Date().toISOString(),
        actor: 'lead.netops@aegiscore.eu',
        action: 'Raised Two-Person Break-Glass PAM request via WALLIX Bastion broker',
        complianceTag: 'NIS2 Art.21 · DORA Art.9',
      },
    ],
  });

  useEffect(() => {
    if (activeRequest.stage !== 'ACTIVE_JIT') return;
    const t = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [activeRequest.stage]);

  const remainingSeconds = useMemo(() => {
    if (!activeRequest.expiresAtMs) return 0;
    return Math.max(0, Math.floor((activeRequest.expiresAtMs - nowMs) / 1000));
  }, [activeRequest.expiresAtMs, nowMs]);

  const handleRaiseNewRequest = (e: React.FormEvent) => {
    e.preventDefault();
    const id = `BG-2026-${Math.floor(100 + Math.random() * 899)}`;
    const nowIso = new Date().toISOString();
    setSodWarning(null);
    setActiveRequest({
      id,
      ticketRef: ticketRef.trim() || 'INC-2026-9001',
      requester: requester.trim() || 'lead.netops@aegiscore.eu',
      targetEnclave,
      pamBroker,
      ttlMinutes,
      justification: justification.trim() || 'Emergency break-glass remediation.',
      stage: 'OTP_PENDING',
      rcdevsFactorUsed: null,
      rcdevsAttestationHash: null,
      approver1: null,
      approver2: null,
      jitTokenPreview: null,
      cisoAssistantSyncId: null,
      expiresAtMs: null,
      auditLog: [
        {
          timestampUtc: nowIso,
          actor: requester,
          action: `Opened Break-Glass request ${id} for ${targetEnclave} (${pamBroker}, ${ttlMinutes}m TTL)`,
          complianceTag: 'ISO 27001 A.5.18 · DORA Art.9',
        },
      ],
    });
  };

  const handleVerifyRcDevs = (factor: 'RCDevs OpenOTP (TOTP)' | 'RCDevs FIDO2 YubiKey 5 FIPS') => {
    if (factor === 'RCDevs OpenOTP (TOTP)' && otpInput.trim().length < 6) {
      setSodWarning('Enter a valid 6-digit RCDevs OpenOTP token code before verifying.');
      return;
    }
    setSodWarning(null);
    const nowIso = new Date().toISOString();
    const attHash = `RCDEVS-ATT-${shortHash(`${activeRequest.id}-${factor}-${nowIso}`)}`;
    setActiveRequest((prev) => ({
      ...prev,
      stage: 'AWAITING_APPROVER_1',
      rcdevsFactorUsed: factor,
      rcdevsAttestationHash: attHash,
      auditLog: [
        {
          timestampUtc: nowIso,
          actor: prev.requester,
          action: `Passed step-up verification via ${factor} (Attestation: ${attHash})`,
          complianceTag: 'NIST SP 800-63B AAL3 · PCI Req.8.4',
        },
        ...prev.auditLog,
      ],
    }));
  };

  const handleApproveStep1 = () => {
    if (selectedApprover1.startsWith(activeRequest.requester)) {
      setSodWarning('Separation of Duties violation: Approver 1 cannot be the same identity as the requester.');
      return;
    }
    setSodWarning(null);
    const nowIso = new Date().toISOString();
    const sig = `FIDO2-SIG1-${shortHash(`${selectedApprover1}-${nowIso}`)}`;
    setActiveRequest((prev) => ({
      ...prev,
      stage: 'AWAITING_APPROVER_2',
      approver1: { principal: selectedApprover1, fido2Signature: sig, timestampUtc: nowIso },
      auditLog: [
        {
          timestampUtc: nowIso,
          actor: selectedApprover1,
          action: `First-Custodian FIDO2 approval signed (${sig})`,
          complianceTag: 'NIST AC-5 Four-Eyes · ANSSI LPM',
        },
        ...prev.auditLog,
      ],
    }));
  };

  const handleApproveStep2 = () => {
    if (selectedApprover2 === selectedApprover1) {
      setSodWarning('Separation of Duties violation: Approver 2 must be a distinct second custodian.');
      return;
    }
    if (selectedApprover2.startsWith(activeRequest.requester)) {
      setSodWarning('Separation of Duties violation: Approver 2 cannot be the requester.');
      return;
    }
    setSodWarning(null);
    const nowIso = new Date().toISOString();
    const sig2 = `FIDO2-SIG2-${shortHash(`${selectedApprover2}-${nowIso}`)}`;
    const cisoId = `CISO-AUD-${shortHash(`${activeRequest.id}-${sig2}`)}`;
    const jitToken =
      activeRequest.pamBroker === 'WALLIX Bastion'
        ? `wallix-jit://session/${activeRequest.id.toLowerCase()}?cert=ed25519-${shortHash(sig2).toLowerCase()}&rec=full-video`
        : `tsh ssh --proxy=teleport.aegiscore.eu:443 --ttl=${activeRequest.ttlMinutes}m --request-id=${activeRequest.id} root@edge-gw`;

    setActiveRequest((prev) => ({
      ...prev,
      stage: 'ACTIVE_JIT',
      approver2: { principal: selectedApprover2, fido2Signature: sig2, timestampUtc: nowIso },
      jitTokenPreview: jitToken,
      cisoAssistantSyncId: cisoId,
      expiresAtMs: Date.now() + prev.ttlMinutes * 60 * 1000,
      auditLog: [
        {
          timestampUtc: nowIso,
          actor: 'AegisCore CISO Assistant Sync',
          action: `Synced dual-custody Break-Glass evidence bundle ${cisoId} to CISO Assistant GRC`,
          complianceTag: 'DORA Art.9 · NIS2 Art.21 · ISO 27001',
        },
        {
          timestampUtc: nowIso,
          actor: selectedApprover2,
          action: `Second-Custodian FIDO2 approval signed (${sig2}) → ${prev.pamBroker} JIT session minted`,
          complianceTag: 'NIST AC-5 / AC-6 · Dual Custody',
        },
        ...prev.auditLog,
      ],
    }));
  };

  const handleRevokeSession = () => {
    const nowIso = new Date().toISOString();
    setActiveRequest((prev) => ({
      ...prev,
      stage: 'REVOKED',
      expiresAtMs: null,
      auditLog: [
        {
          timestampUtc: nowIso,
          actor: 'SOC Emergency Kill-Switch',
          action: `Revoked ${prev.pamBroker} JIT credential & finalized session recording hash in CISO Assistant`,
          complianceTag: 'Zero Standing Privilege · Session Closed',
        },
        ...prev.auditLog,
      ],
    }));
  };

  const handleDownloadCisoAudit = () => {
    const blob = new Blob(
      [
        JSON.stringify(
          {
            schema: 'aegiscore.ciso_assistant.break_glass_pam_audit.v1',
            exportedAtUtc: new Date().toISOString(),
            cisoAssistantEvidenceId: activeRequest.cisoAssistantSyncId ?? 'PENDING_APPROVAL',
            request: activeRequest,
          },
          null,
          2
        ),
      ],
      { type: 'application/json;charset=utf-8' }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ciso-assistant-break-glass-${activeRequest.id.toLowerCase()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const stageStepIndex =
    activeRequest.stage === 'OTP_PENDING'
      ? 1
      : activeRequest.stage === 'AWAITING_APPROVER_1'
        ? 2
        : activeRequest.stage === 'AWAITING_APPROVER_2'
          ? 3
          : activeRequest.stage === 'ACTIVE_JIT' || activeRequest.stage === 'REVOKED'
            ? 4
            : 0;

  return (
    <section
      data-testid="break-glass-pam-workflow"
      className="bg-slate-950/90 border border-amber-500/30 rounded-xl overflow-hidden shadow-xl shadow-amber-950/15"
    >
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 bg-gradient-to-r from-amber-950/30 via-slate-950 to-purple-950/30 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-amber-400" />
            <h3 className="text-sm font-bold uppercase tracking-wide text-slate-100">
              Two-Person Break-Glass PAM Approval Workflow (RCDevs + WALLIX / Teleport → CISO Assistant)
            </h3>
            <span
              className={`px-2 py-0.5 text-[10px] font-mono font-bold rounded border ${
                activeRequest.stage === 'ACTIVE_JIT'
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                  : activeRequest.stage === 'REVOKED'
                    ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                    : 'bg-amber-500/15 text-amber-300 border-amber-500/40'
              }`}
            >
              {activeRequest.stage.replace(/_/g, ' ')}
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Enforces RCDevs OpenOTP/FIDO2 step-up authentication, independent Four-Eyes custodian signatures, ephemeral WALLIX Bastion or Teleport JIT sessions, and automated CISO Assistant audit trail synchronization.
          </p>
        </div>

        <button
          type="button"
          onClick={handleDownloadCisoAudit}
          className="px-3 py-1.5 rounded-lg bg-purple-500/15 hover:bg-purple-500/25 text-purple-200 border border-purple-500/40 text-xs font-mono font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer"
        >
          <Download className="w-3.5 h-3.5" />
          <span>Export CISO Assistant Evidence</span>
        </button>
      </div>

      {/* Visual 5-Stage Dual-Custody Progress Pipeline */}
      <div className="px-5 py-4 border-b border-slate-800 bg-slate-950">
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
          {[
            { idx: 0, title: '1. Break-Glass Raised', sub: activeRequest.ticketRef },
            { idx: 1, title: '2. RCDevs OpenOTP/FIDO2', sub: activeRequest.rcdevsFactorUsed ? 'AAL3 Verified' : 'Step-Up Required' },
            { idx: 2, title: '3. Approver 1 (L3 SOC)', sub: activeRequest.approver1 ? 'FIDO2 Signed' : 'Pending' },
            { idx: 3, title: '4. Approver 2 (L4 CISO)', sub: activeRequest.approver2 ? 'Four-Eyes Signed' : 'Pending' },
            {
              idx: 4,
              title: `5. ${activeRequest.pamBroker.split(' ')[0]} JIT + GRC`,
              sub: activeRequest.cisoAssistantSyncId ? 'CISO Assistant Synced' : 'Awaiting Mint',
            },
          ].map((step) => {
            const done = stageStepIndex > step.idx || (step.idx === 4 && activeRequest.stage === 'ACTIVE_JIT');
            const current = stageStepIndex === step.idx && activeRequest.stage !== 'REVOKED';
            return (
              <div
                key={step.idx}
                className={`rounded-lg border p-2.5 font-mono transition-all ${
                  done
                    ? 'bg-emerald-950/30 border-emerald-500/50 text-emerald-200'
                    : current
                      ? 'bg-amber-950/35 border-amber-400/70 text-amber-200 shadow-sm shadow-amber-900/30'
                      : 'bg-slate-900/60 border-slate-800 text-slate-500'
                }`}
              >
                <div className="text-[11px] font-bold flex items-center gap-1.5">
                  {done ? (
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  ) : current ? (
                    <Radio className="w-3.5 h-3.5 text-amber-400 animate-pulse shrink-0" />
                  ) : (
                    <Lock className="w-3 h-3 text-slate-600 shrink-0" />
                  )}
                  <span className="truncate">{step.title}</span>
                </div>
                <div className="text-[10px] opacity-80 mt-1 truncate">{step.sub}</div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Main Split: Request Composer & Active Dual-Custody Gate */}
      <div className="p-5 grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left: Raise New Emergency Break-Glass Request */}
        <form
          onSubmit={handleRaiseNewRequest}
          className="lg:col-span-5 bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-3"
        >
          <div className="text-xs font-mono font-bold text-amber-300 uppercase flex items-center gap-1.5">
            <ShieldAlert className="w-3.5 h-3.5" />
            <span>New Emergency Break-Glass Request</span>
          </div>

          <div className="grid grid-cols-2 gap-2.5">
            <div className="space-y-1">
              <label className="text-[10px] font-mono text-slate-400 uppercase">Requester Principal</label>
              <input
                type="text"
                value={requester}
                onChange={(e) => setRequester(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-amber-400"
              />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-mono text-slate-400 uppercase">Incident Ticket Ref</label>
              <input
                type="text"
                value={ticketRef}
                onChange={(e) => setTicketRef(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-amber-400"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label className="text-[10px] font-mono text-slate-400 uppercase">Target Privileged Enclave</label>
            <select
              value={targetEnclave}
              onChange={(e) => setTargetEnclave(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-amber-400"
            >
              {TARGET_ENCLAVES.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-2 gap-2.5">
            <div className="space-y-1">
              <label className="text-[10px] font-mono text-slate-400 uppercase">PAM Session Broker</label>
              <select
                value={pamBroker}
                onChange={(e) => setPamBroker(e.target.value as PamBroker)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-amber-400"
              >
                <option value="WALLIX Bastion">WALLIX Bastion (EU Sovereign)</option>
                <option value="Teleport Enterprise">Teleport Enterprise (Cert JIT)</option>
              </select>
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-mono text-slate-400 uppercase">Ephemeral TTL</label>
              <select
                value={ttlMinutes}
                onChange={(e) => setTtlMinutes(Number(e.target.value))}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-amber-400"
              >
                <option value={15}>15 Minutes (Strict)</option>
                <option value={30}>30 Minutes (Standard P1)</option>
                <option value={60}>60 Minutes (Extended IR)</option>
              </select>
            </div>
          </div>

          <div className="space-y-1">
            <label className="text-[10px] font-mono text-slate-400 uppercase">Emergency Justification</label>
            <textarea
              rows={2}
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-amber-400"
            />
          </div>

          <button
            type="submit"
            className="w-full px-3 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-mono font-bold transition-colors cursor-pointer"
          >
            Initiate Break-Glass Request
          </button>
        </form>

        {/* Right: Interactive RCDevs Step-Up & Two-Person Approval Gate */}
        <div className="lg:col-span-7 space-y-4">
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-slate-800">
              <div>
                <div className="text-xs font-mono font-bold text-slate-100">
                  Active Request {activeRequest.id} · {activeRequest.targetEnclave}
                </div>
                <div className="text-[11px] font-mono text-slate-400">
                  Requester: {activeRequest.requester} · Broker: {activeRequest.pamBroker} · TTL: {activeRequest.ttlMinutes}m
                </div>
              </div>
              {activeRequest.stage === 'ACTIVE_JIT' && (
                <div className="flex items-center gap-2">
                  <span className="px-2.5 py-1 rounded bg-emerald-500/20 border border-emerald-500/50 text-emerald-300 text-xs font-mono font-bold tabular-nums inline-flex items-center gap-1">
                    <Clock className="w-3.5 h-3.5" />
                    {Math.floor(remainingSeconds / 60)}m {(remainingSeconds % 60).toString().padStart(2, '0')}s
                  </span>
                  <button
                    type="button"
                    onClick={handleRevokeSession}
                    className="px-2.5 py-1 rounded bg-rose-600 hover:bg-rose-500 text-white text-xs font-mono font-bold inline-flex items-center gap-1 cursor-pointer"
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    <span>Kill Session</span>
                  </button>
                </div>
              )}
            </div>

            {sodWarning && (
              <div className="p-2.5 rounded-lg bg-rose-950/50 border border-rose-500/50 text-xs font-mono text-rose-200 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
                <span>{sodWarning}</span>
              </div>
            )}

            {/* Step 1: RCDevs OpenOTP / FIDO2 Verification */}
            {activeRequest.stage === 'OTP_PENDING' && (
              <div className="p-3.5 rounded-lg bg-slate-950 border border-cyan-500/40 space-y-3">
                <div className="text-xs font-mono font-bold text-cyan-300 flex items-center gap-1.5">
                  <Fingerprint className="w-4 h-4" />
                  <span>STEP 2 · RCDEVS WEB-ADM / OPENOTP &amp; FIDO2 STEP-UP CHALLENGE</span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    maxLength={8}
                    value={otpInput}
                    onChange={(e) => setOtpInput(e.target.value)}
                    placeholder="6-digit OpenOTP"
                    aria-label="RCDevs OpenOTP 6-digit challenge token"
                    className="w-40 bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs font-mono text-cyan-200 tracking-widest focus:outline-none focus:border-cyan-400"
                  />
                  <button
                    type="button"
                    data-testid="verify-rcdevs-otp-btn"
                    onClick={() => handleVerifyRcDevs('RCDevs OpenOTP (TOTP)')}
                    className="px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-mono font-bold cursor-pointer"
                  >
                    Verify OpenOTP Token
                  </button>
                  <button
                    type="button"
                    onClick={() => handleVerifyRcDevs('RCDevs FIDO2 YubiKey 5 FIPS')}
                    className="px-3 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-200 border border-emerald-500/50 text-xs font-mono font-bold inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Fingerprint className="w-3.5 h-3.5" />
                    <span>Tap FIDO2 YubiKey FIPS</span>
                  </button>
                </div>
              </div>
            )}

            {/* Step 2: First Custodian Approval */}
            {activeRequest.stage === 'AWAITING_APPROVER_1' && (
              <div className="p-3.5 rounded-lg bg-slate-950 border border-amber-500/40 space-y-3">
                <div className="text-xs font-mono font-bold text-amber-300 flex items-center gap-1.5">
                  <UserCheck className="w-4 h-4" />
                  <span>STEP 3 · FIRST CUSTODIAN APPROVAL (FOUR-EYES QUORUM 1 OF 2)</span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={selectedApprover1}
                    onChange={(e) => setSelectedApprover1(e.target.value)}
                    className="flex-1 min-w-[220px] bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100"
                  >
                    {APPROVER_POOL.map((a) => (
                      <option key={a} value={a}>
                        {a}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    data-testid="approve-custodian-1-btn"
                    onClick={handleApproveStep1}
                    className="px-3.5 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-mono font-bold cursor-pointer"
                  >
                    Sign Approver 1 (FIDO2)
                  </button>
                </div>
              </div>
            )}

            {/* Step 3: Second Independent Custodian Approval */}
            {activeRequest.stage === 'AWAITING_APPROVER_2' && (
              <div className="p-3.5 rounded-lg bg-slate-950 border border-purple-500/40 space-y-3">
                <div className="text-xs font-mono font-bold text-purple-300 flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4" />
                  <span>STEP 4 · SECOND INDEPENDENT CUSTODIAN APPROVAL (QUORUM 2 OF 2)</span>
                </div>
                <div className="text-[11px] font-mono text-emerald-300">
                  ✓ Approver 1 Signed: {activeRequest.approver1?.principal} ({activeRequest.approver1?.fido2Signature})
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={selectedApprover2}
                    onChange={(e) => setSelectedApprover2(e.target.value)}
                    className="flex-1 min-w-[220px] bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100"
                  >
                    {APPROVER_POOL.map((a) => (
                      <option key={a} value={a}>
                        {a}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    data-testid="approve-custodian-2-btn"
                    onClick={handleApproveStep2}
                    className="px-3.5 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-mono font-bold cursor-pointer"
                  >
                    Co-Sign &amp; Mint {activeRequest.pamBroker.split(' ')[0]} JIT + Sync GRC
                  </button>
                </div>
              </div>
            )}

            {/* Active JIT Session + CISO Assistant Sync Confirmation */}
            {activeRequest.stage === 'ACTIVE_JIT' && activeRequest.jitTokenPreview && (
              <div className="p-3.5 rounded-lg bg-emerald-950/30 border border-emerald-500/50 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                  <span className="text-emerald-300 font-bold flex items-center gap-1.5">
                    <CheckCircle2 className="w-4 h-4" />
                    <span>{activeRequest.pamBroker.toUpperCase()} EPHEMERAL JIT SESSION ACTIVE</span>
                  </span>
                  <span className="text-purple-300 inline-flex items-center gap-1 text-[11px]">
                    <Send className="w-3 h-3" />
                    CISO Assistant Synced: {activeRequest.cisoAssistantSyncId}
                  </span>
                </div>
                <code className="block bg-slate-950 border border-slate-800 rounded p-2.5 text-[11px] font-mono text-cyan-200 break-all">
                  {activeRequest.jitTokenPreview}
                </code>
              </div>
            )}

            {/* Real-Time Immutable CISO Assistant Audit Trail */}
            <div className="space-y-1.5">
              <div className="text-[11px] font-mono font-bold text-slate-400 uppercase">
                CISO Assistant Live Audit Trail ({activeRequest.auditLog.length} events)
              </div>
              <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
                {activeRequest.auditLog.map((entry, idx) => (
                  <div
                    key={idx}
                    className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-[11px] font-mono flex flex-wrap items-center justify-between gap-2"
                  >
                    <div className="space-y-0.5">
                      <div className="text-slate-200">{entry.action}</div>
                      <div className="text-[10px] text-slate-500">
                        {entry.actor} · {entry.timestampUtc.slice(11, 19)} UTC
                      </div>
                    </div>
                    <span className="px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30 text-[10px]">
                      {entry.complianceTag}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
