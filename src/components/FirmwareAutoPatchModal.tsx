import React, { useState, useEffect, useRef } from 'react';
import {
  X,
  DownloadCloud,
  ShieldCheck,
  CheckCircle2,
  RefreshCw,
  AlertTriangle,
  Lock,
  Cpu,
  Play,
  FileCheck2,
  Server,
} from 'lucide-react';
import type { RackApplianceRecord } from './PhysicalHardwareAuditView';

export interface SignedVendorFirmwarePackage {
  vendorName: string;
  repositoryUrl: string;
  packageFilename: string;
  targetVersion: string;
  releaseDate: string;
  packageSizeMb: number;
  signedSha256: string;
  signatureAlgorithm: string;
  signerKeyFingerprint: string;
  resolvedCveIds: string[];
  changelogSummary: string;
}

interface FirmwareAutoPatchModalProps {
  appliance: RackApplianceRecord;
  onClose: () => void;
  onCompleteStagedDeployment: (
    applianceId: string,
    pkg: SignedVendorFirmwarePackage
  ) => void;
}

function deterministicHex(seed: string, length: number): string {
  let h1 = 0x811c9dc5 ^ seed.length;
  let h2 = 0x9e3779b9 ^ seed.length;
  for (let i = 0; i < seed.length; i++) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 16777619);
    h2 = Math.imul(h2 ^ ch, 2654435761);
  }
  let out = '';
  let n1 = (h1 >>> 0) + 7;
  let n2 = (h2 >>> 0) + 13;
  while (out.length < length) {
    n1 = Math.imul(n1 ^ (n1 >>> 16), 2246822507) >>> 0;
    n2 = Math.imul(n2 ^ (n2 >>> 13), 3266489909) >>> 0;
    out += (n1 ^ n2).toString(16).padStart(8, '0');
  }
  return out.slice(0, length);
}

/**
 * Simulated Manufacturer Signed Firmware Repository API
 */
function fetchSignedVendorFirmwareMock(
  appliance: RackApplianceRecord
): Promise<SignedVendorFirmwarePackage> {
  const lower = `${appliance.vendor} ${appliance.hardwareModel} ${appliance.hostname}`.toLowerCase();
  const cveIds = appliance.sbomComponents.flatMap((c) => c.cves.map((v) => v.cveId));

  let repositoryUrl = 'https://repo.sovereign-firmware.eu/signed-lts/';
  let packageFilename = `${appliance.hostname}-${appliance.targetSignedFirmware}.signed.bin`;
  let packageSizeMb = 248;
  let signatureAlgorithm = 'ML-DSA-65 + RSA-4096 Dual-Sign';
  let changelogSummary =
    'Hardened vendor LTS release resolving tracked SBOM CVEs and restoring signed secure-boot measurements.';

  if (lower.includes('palo')) {
    repositoryUrl = 'https://updates.paloaltonetworks.com/panos/signed-lts/';
    packageFilename = `PanOS_5400-${appliance.targetSignedFirmware}.tgz.sig`;
    packageSizeMb = 612;
    changelogSummary =
      'Resolves PAN-OS management web interface authentication bypass & privilege escalation advisories (CISA KEV); updates OpenSSL FIPS module.';
  } else if (lower.includes('forti')) {
    repositoryUrl = 'https://support.fortinet.com/firmware/fortigate/3000f/';
    packageFilename = `FGT_3000F-v${appliance.targetSignedFirmware}-build2726-FORTINET.out`;
    packageSizeMb = 418;
    changelogSummary =
      'Patches Node.js websocket management authentication bypass (CVE-2024-55591) and embedded OpenSSL buffer overread.';
  } else if (lower.includes('cisco')) {
    repositoryUrl = 'https://software.cisco.com/download/signed-ftd/4200/';
    packageFilename = `Cisco_FTD_SSP_FP4K-${appliance.targetSignedFirmware}.pkg.spa`;
    packageSizeMb = 845;
    changelogSummary =
      'Re-flashes signed ROMMON bootloader (v1.1.19-SIGNED) and FTD web services image to eliminate persistent firmware implant vector (CVE-2024-20353).';
  } else if (lower.includes('bull') || lower.includes('outscale')) {
    repositoryUrl = 'https://repo.outscale.eu/secnumcloud/bullsequana-bmc/';
    packageFilename = `BullSequana_EDK2_OpenBMC-${appliance.targetSignedFirmware}.cap.sig`;
    packageSizeMb = 164;
    changelogSummary =
      'Upgrades Tianocore EDK2 UEFI PXE stack (2024.11-sec) closing CVE-2024-38796 and enforces Redfish TLS 1.3 mutual auth.';
  }

  const pkg: SignedVendorFirmwarePackage = {
    vendorName: appliance.vendor,
    repositoryUrl: `${repositoryUrl}${packageFilename}`,
    packageFilename,
    targetVersion: appliance.targetSignedFirmware,
    releaseDate: '2026-11-28 UTC',
    packageSizeMb,
    signedSha256: deterministicHex(`vendor-signed-${appliance.id}-${appliance.targetSignedFirmware}`, 64),
    signatureAlgorithm,
    signerKeyFingerprint: `FP:${deterministicHex(`pubkey-${appliance.vendor}`, 32).toUpperCase().match(/.{1,4}/g)?.join(':')}`,
    resolvedCveIds: cveIds,
    changelogSummary,
  };

  return new Promise((resolve) => {
    window.setTimeout(() => resolve(pkg), 750);
  });
}

const DEPLOYMENT_STAGES = [
  {
    id: 'verify_sig',
    title: 'Stage 1 · Cryptographic Vendor Signature & SHA-256 Verification',
    detail: 'Validate manufacturer X.509/PGP signature chain and golden SHA-256 image checksum.',
  },
  {
    id: 'sandbox_preflight',
    title: 'Stage 2 · Pre-Flight Sandbox & HA Config Parity Check',
    detail: 'Dry-run active firewall policies & routing tables against target firmware image.',
  },
  {
    id: 'standby_flash',
    title: 'Stage 3 · Canary / Standby Rack Blade Flash & TPM 2.0 Measurement',
    detail: 'Write signed image to secondary flash bank over out-of-band Redfish/IPMI and attest PCR0/PCR7.',
  },
  {
    id: 'live_promote',
    title: 'Stage 4 · Hitless Failover & Post-Flash CycloneDX SBOM Re-Attestation',
    detail: 'Promote patched bank to active, verify zero packet drops, and seal Compliance Audit Log.',
  },
];

export const FirmwareAutoPatchModal: React.FC<FirmwareAutoPatchModalProps> = ({
  appliance,
  onClose,
  onCompleteStagedDeployment,
}) => {
  const [phase, setPhase] = useState<'FETCHING' | 'READY' | 'DEPLOYING' | 'COMPLETED'>('FETCHING');
  const [pkg, setPkg] = useState<SignedVendorFirmwarePackage | null>(null);
  const [deploymentMode, setDeploymentMode] = useState<'CANARY_HA' | 'MAINTENANCE_WINDOW'>('CANARY_HA');
  const [activeStageIdx, setActiveStageIdx] = useState<number>(-1);
  const [completedStages, setCompletedStages] = useState<number[]>([]);
  const timersRef = useRef<number[]>([]);

  useEffect(() => {
    let mounted = true;
    fetchSignedVendorFirmwareMock(appliance).then((result) => {
      if (mounted) {
        setPkg(result);
        setPhase('READY');
      }
    });

    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && phase !== 'DEPLOYING') onClose();
    };
    window.addEventListener('keydown', handleEsc);

    return () => {
      mounted = false;
      window.removeEventListener('keydown', handleEsc);
      timersRef.current.forEach((t) => window.clearTimeout(t));
      timersRef.current = [];
    };
  }, [appliance]);

  const handleStartStagedDeployment = () => {
    if (!pkg || phase !== 'READY') return;
    setPhase('DEPLOYING');
    setActiveStageIdx(0);
    setCompletedStages([]);

    const stepMs = 780;
    DEPLOYMENT_STAGES.forEach((_, idx) => {
      const startTimer = window.setTimeout(() => {
        setActiveStageIdx(idx);
      }, idx * stepMs);

      const doneTimer = window.setTimeout(() => {
        setCompletedStages((prev) => [...prev, idx]);
        if (idx === DEPLOYMENT_STAGES.length - 1) {
          setPhase('COMPLETED');
          onCompleteStagedDeployment(appliance.id, pkg);
        }
      }, idx * stepMs + 640);

      timersRef.current.push(startTimer, doneTimer);
    });
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Firmware Auto-Patch for ${appliance.hostname}`}
      className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-4 overflow-y-auto"
    >
      <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-2xl overflow-hidden shadow-2xl">
        {/* Modal Header */}
        <div className="px-5 py-4 border-b border-slate-800 flex items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-mono text-emerald-400">
              <DownloadCloud className="w-3.5 h-3.5 shrink-0" />
              <span>Firmware Auto-Patch · Signed Manufacturer Repository</span>
            </div>
            <h2 className="text-base font-bold text-slate-100">
              Staged Firmware Deployment — {appliance.hostname}
            </h2>
            <div className="text-xs font-mono text-slate-400">
              {appliance.datacenterCage} · {appliance.rackUnit} · {appliance.hardwareModel}
            </div>
          </div>
          <button
            type="button"
            disabled={phase === 'DEPLOYING'}
            onClick={onClose}
            aria-label="Close Firmware Auto-Patch modal"
            className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-300 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="p-5 space-y-5 max-h-[75vh] overflow-y-auto">
          {phase === 'FETCHING' && (
            <div className="py-10 flex flex-col items-center justify-center gap-3 text-center">
              <RefreshCw className="w-6 h-6 text-cyan-400 animate-spin" />
              <div className="text-sm font-semibold text-slate-100">
                Querying Signed Manufacturer Repository API...
              </div>
              <p className="text-xs text-slate-400 max-w-md font-mono">
                Authenticating mTLS session with {appliance.vendor} release mirror &amp; fetching signed LTS firmware manifest for {appliance.firmwareVersion} → {appliance.targetSignedFirmware}.
              </p>
            </div>
          )}

          {pkg && phase !== 'FETCHING' && (
            <>
              {/* Pulled Signed Firmware Manifest Card */}
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-slate-800">
                  <div className="flex items-center gap-2 text-xs font-semibold text-emerald-400">
                    <FileCheck2 className="w-4 h-4 shrink-0" />
                    <span>Signed Vendor Package Retrieved &amp; Ready</span>
                  </div>
                  <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                    {pkg.packageSizeMb} MB · Released {pkg.releaseDate}
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div>
                    <div className="text-[11px] text-slate-500 font-mono">Repository URI</div>
                    <div className="text-cyan-300 font-mono text-[11px] break-all mt-0.5">
                      {pkg.repositoryUrl}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 font-mono">Firmware Upgrade Path</div>
                    <div className="text-slate-100 font-mono font-semibold mt-0.5">
                      {appliance.firmwareVersion} →{' '}
                      <span className="text-emerald-400">{pkg.targetVersion}</span>
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 font-mono">Signature Verification</div>
                    <div className="text-slate-200 font-mono text-[11px] mt-0.5">
                      {pkg.signatureAlgorithm}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 font-mono">Vendor Key Fingerprint</div>
                    <div className="text-slate-300 font-mono text-[11px] truncate mt-0.5">
                      {pkg.signerKeyFingerprint}
                    </div>
                  </div>
                </div>

                <div className="text-[11px] font-mono">
                  <div className="text-slate-500 mb-0.5">Signed Golden Image SHA-256</div>
                  <div className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-emerald-300 break-all">
                    {pkg.signedSha256}
                  </div>
                </div>

                <p className="text-xs text-slate-300 leading-relaxed">{pkg.changelogSummary}</p>

                {pkg.resolvedCveIds.length > 0 && (
                  <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-amber-300 pt-1">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>Remediates: {pkg.resolvedCveIds.join(' · ')}</span>
                  </div>
                )}
              </div>

              {/* Staged Rollout Policy Selector */}
              {phase === 'READY' && (
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-slate-200">
                    Select Staged Deployment Strategy
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <button
                      type="button"
                      onClick={() => setDeploymentMode('CANARY_HA')}
                      className={`p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                        deploymentMode === 'CANARY_HA'
                          ? 'bg-emerald-950/25 border-emerald-500/50 text-slate-100'
                          : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-center justify-between text-xs font-semibold">
                        <span>Hitless HA Standby Canary</span>
                        <Server className="w-3.5 h-3.5 text-emerald-400" />
                      </div>
                      <p className="text-[11px] text-slate-400 mt-1">
                        Flash secondary bank first, attest TPM PCR0/PCR7, then fail over with zero packet drop.
                      </p>
                    </button>

                    <button
                      type="button"
                      onClick={() => setDeploymentMode('MAINTENANCE_WINDOW')}
                      className={`p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                        deploymentMode === 'MAINTENANCE_WINDOW'
                          ? 'bg-cyan-950/25 border-cyan-500/50 text-slate-100'
                          : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-center justify-between text-xs font-semibold">
                        <span>Isolated Drain + Flash (VLAN 999)</span>
                        <Lock className="w-3.5 h-3.5 text-cyan-400" />
                      </div>
                      <p className="text-[11px] text-slate-400 mt-1">
                        Drain active flows to peer node, isolate management port, flash &amp; re-verify SBOM.
                      </p>
                    </button>
                  </div>
                </div>
              )}

              {/* 4-Stage Execution Stepper */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                  <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Staged Deployment Execution Plan</span>
                </div>
                <div className="divide-y divide-slate-800 border border-slate-800 rounded-lg bg-slate-950">
                  {DEPLOYMENT_STAGES.map((stage, idx) => {
                    const isDone = completedStages.includes(idx);
                    const isRunning = phase === 'DEPLOYING' && activeStageIdx === idx && !isDone;
                    return (
                      <div key={stage.id} className="px-3.5 py-2.5 flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <div className="text-xs font-semibold text-slate-200">{stage.title}</div>
                          <div className="text-[11px] text-slate-400 mt-0.5">{stage.detail}</div>
                        </div>
                        <div className="shrink-0 pt-0.5 text-[11px] font-mono">
                          {isDone ? (
                            <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                              <CheckCircle2 className="w-3.5 h-3.5" /> Passed
                            </span>
                          ) : isRunning ? (
                            <span className="inline-flex items-center gap-1 text-cyan-300 font-semibold">
                              <RefreshCw className="w-3.5 h-3.5 animate-spin" /> Running
                            </span>
                          ) : (
                            <span className="text-slate-500">Queued</span>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {phase === 'COMPLETED' && (
                <div className="bg-emerald-950/25 border border-emerald-500/40 rounded-lg p-3.5 flex items-start gap-2.5 text-xs">
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  <div className="space-y-0.5">
                    <div className="font-semibold text-emerald-300">
                      Staged Firmware Deployment Complete &amp; Attested
                    </div>
                    <p className="text-slate-300">
                      {appliance.hostname} is now running signed firmware {pkg.targetVersion} with 0 open CVEs and verified TPM 2.0 PCR0/PCR7 measurements. An immutable record has been appended to the Compliance Audit Log.
                    </p>
                  </div>
                </div>
              )}
            </>
          )}
        </div>

        {/* Footer Actions */}
        <div className="px-5 py-3.5 border-t border-slate-800 bg-slate-950/60 flex items-center justify-between gap-3">
          <span className="text-[11px] font-mono text-slate-400">
            {phase === 'READY'
              ? 'Administrator authorization required to initiate staged rollout'
              : phase === 'DEPLOYING'
              ? 'Executing hitless out-of-band firmware flash...'
              : phase === 'COMPLETED'
              ? 'Compliance Audit Log updated'
              : 'Connecting to vendor release repository...'}
          </span>

          <div className="flex items-center gap-2">
            {phase !== 'COMPLETED' ? (
              <>
                <button
                  type="button"
                  disabled={phase === 'DEPLOYING'}
                  onClick={onClose}
                  className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-300 text-xs font-medium transition-colors cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={phase !== 'READY'}
                  onClick={handleStartStagedDeployment}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 text-slate-950 text-xs font-semibold transition-colors cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5 fill-current" />
                  Initiate Staged Deployment
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold transition-colors cursor-pointer"
              >
                Done
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
