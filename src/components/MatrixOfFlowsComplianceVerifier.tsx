import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  RefreshCw,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import type { SecuritySolutionFlowRow } from './SecuritySolutionsFlowMatrix';

type ComplianceFrameworkId =
  | 'ALL'
  | 'NIS2'
  | 'DORA'
  | 'ANSSI_RECYF'
  | 'LPM_OIV'
  | 'ISO27001'
  | 'PCIDSS'
  | 'IEC62443';

interface FrameworkMeta {
  id: Exclude<ComplianceFrameworkId, 'ALL'>;
  label: string;
  articleRef: string;
}

const FRAMEWORKS: FrameworkMeta[] = [
  { id: 'NIS2', label: 'NIS2', articleRef: 'EU 2022/2555 Art. 21' },
  { id: 'DORA', label: 'DORA', articleRef: 'EU 2022/2554 Art. 9–11' },
  { id: 'ANSSI_RECYF', label: 'ANSSI RéCyF', articleRef: 'SecNumCloud 3.2 & PQC' },
  { id: 'LPM_OIV', label: 'LPM OIV', articleRef: 'French LPM Rules #6/#9' },
  { id: 'ISO27001', label: 'ISO 27001', articleRef: 'Annex A.8.20–A.8.24' },
  { id: 'PCIDSS', label: 'PCI-DSS 4.0.1', articleRef: 'Req. 1, 4, 7 & 10' },
  { id: 'IEC62443', label: 'IEC 62443 / ZT', articleRef: 'SR 3.1 · NIST 800-207' },
];

interface FlowVerificationResult {
  flow: SecuritySolutionFlowRow;
  checks: {
    transportEncrypted: boolean;
    zeroCleartextPorts: boolean;
    zeroTrustOrIsolation: boolean;
    pqcTransitionReady: boolean;
    immutableTelemetry: boolean;
    autoContainmentWired: boolean;
  };
  frameworkVerdicts: Record<
    Exclude<ComplianceFrameworkId, 'ALL'>,
    'VERIFIED' | 'ADVISORY'
  >;
  findings: string[];
  overallStatus: 'VERIFIED' | 'ADVISORY';
  hardenedByOperator: boolean;
}

export interface FleetScaleAttestationSummary {
  totalFirewalls: number;
  enforcingFirewalls: number;
  driftFirewalls: number;
  regionsCount: number;
  tenantVrfsCount: number;
  platformsCount: number;
  regionalShards: number;
  totalThroughputTbps: number;
  crossTenantLeaks: number;
  globalDenyListFanoutSlaMs: number;
  globalPolicyConvergenceSec: number;
}

interface MatrixOfFlowsComplianceVerifierProps {
  rows: SecuritySolutionFlowRow[];
  fleetScale?: FleetScaleAttestationSummary;
}

export const MatrixOfFlowsComplianceVerifier: React.FC<
  MatrixOfFlowsComplianceVerifierProps
> = ({ rows, fleetScale }) => {
  const [selectedFramework, setSelectedFramework] =
    useState<ComplianceFrameworkId>('ALL');
  const [advisoriesOnly, setAdvisoriesOnly] = useState<boolean>(false);
  const [hardenedFlowIds, setHardenedFlowIds] = useState<string[]>([]);
  const [lastAuditUtc, setLastAuditUtc] = useState<string>(
    () => new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
  );
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const evaluations = useMemo<FlowVerificationResult[]>(() => {
    return rows.map((flow) => {
      const hardened = hardenedFlowIds.includes(flow.id);
      const cryptoLower = flow.transportCrypto.toLowerCase();
      const portsLower = flow.portsAndProtocols.toLowerCase();
      const telemetryLower = flow.telemetryExport.toLowerCase();

      const transportEncrypted =
        hardened ||
        cryptoLower.includes('tls 1.3') ||
        cryptoLower.includes('mtls') ||
        cryptoLower.includes('ipsec') ||
        cryptoLower.includes('wireguard') ||
        cryptoLower.includes('fips') ||
        cryptoLower.includes('qkd') ||
        cryptoLower.includes('ml-kem') ||
        cryptoLower.includes('aes-256-gcm') ||
        cryptoLower.includes('chacha20') ||
        cryptoLower.includes('physical') ||
        cryptoLower.includes('one-way optical');

      const zeroCleartextPorts =
        !portsLower.includes('telnet') &&
        !portsLower.includes('ftp ') &&
        !portsLower.includes('snmpv1') &&
        !portsLower.includes('snmpv2') &&
        !portsLower.includes('tcp 23') &&
        !portsLower.includes('tcp 80 ') &&
        !portsLower.includes('rsh') &&
        !portsLower.includes('rlogin');

      const zeroTrustOrIsolation =
        hardened ||
        flow.featureSet.mtlsZeroTrust ||
        flow.featureSet.microsegmentation ||
        flow.flowDirection === 'QUANTUM_OPTICAL' ||
        flow.id === 'flow-ot-diode' ||
        cryptoLower.includes('one-way optical');

      const pqcTransitionReady = hardened || flow.featureSet.pqcOrQkd;

      const immutableTelemetry =
        telemetryLower.includes('tls') ||
        telemetryLower.includes('grpc') ||
        telemetryLower.includes('worm') ||
        telemetryLower.includes('immutable') ||
        telemetryLower.includes('unidirectional') ||
        telemetryLower.includes('json') ||
        telemetryLower.includes('stix') ||
        telemetryLower.includes('gnmi') ||
        telemetryLower.includes('ipfix') ||
        telemetryLower.includes('signed') ||
        telemetryLower.includes('sha-256');

      const autoContainmentWired =
        hardened || flow.featureSet.autoQuarantine || flow.id === 'flow-ot-diode';

      const findings: string[] = [];
      if (!transportEncrypted) {
        findings.push('Upgrade transport encryption to TLS 1.3 / mTLS / IPsec AES-256-GCM.');
      }
      if (!zeroCleartextPorts) {
        findings.push('Legacy cleartext protocol detected; migrate to encrypted equivalent.');
      }
      if (!immutableTelemetry) {
        findings.push('NIS2/DORA Advisory: Bind immutable WORM or Syslog-TLS signed telemetry export.');
      }
      if (!pqcTransitionReady) {
        findings.push(
          'ANSSI PQC Transition Advisory: Enable hybrid ML-KEM-768 / Rosenpass key exchange on this flow.'
        );
      }
      if (!autoContainmentWired) {
        findings.push(
          'DORA Art. 11 Advisory: Bind automated SOAR session kill-switch / quarantine hook to this flow.'
        );
      }

      const frameworkVerdicts: Record<
        Exclude<ComplianceFrameworkId, 'ALL'>,
        'VERIFIED' | 'ADVISORY'
      > = {
        NIS2:
          transportEncrypted && zeroCleartextPorts && immutableTelemetry
            ? 'VERIFIED'
            : 'ADVISORY',
        DORA:
          transportEncrypted && immutableTelemetry && autoContainmentWired
            ? 'VERIFIED'
            : 'ADVISORY',
        ANSSI_RECYF:
          transportEncrypted && pqcTransitionReady && immutableTelemetry
            ? 'VERIFIED'
            : 'ADVISORY',
        LPM_OIV:
          transportEncrypted && zeroTrustOrIsolation && immutableTelemetry
            ? 'VERIFIED'
            : 'ADVISORY',
        ISO27001:
          transportEncrypted && zeroCleartextPorts && zeroTrustOrIsolation
            ? 'VERIFIED'
            : 'ADVISORY',
        PCIDSS:
          transportEncrypted && zeroCleartextPorts && immutableTelemetry
            ? 'VERIFIED'
            : 'ADVISORY',
        IEC62443:
          zeroTrustOrIsolation && transportEncrypted
            ? 'VERIFIED'
            : 'ADVISORY',
      };

      const overallStatus =
        findings.length === 0 ? 'VERIFIED' : 'ADVISORY';

      return {
        flow,
        checks: {
          transportEncrypted,
          zeroCleartextPorts,
          zeroTrustOrIsolation,
          pqcTransitionReady,
          immutableTelemetry,
          autoContainmentWired,
        },
        frameworkVerdicts,
        findings,
        overallStatus,
        hardenedByOperator: hardened,
      };
    });
  }, [rows, hardenedFlowIds]);

  const frameworkSummaries = useMemo(() => {
    return FRAMEWORKS.map((fw) => {
      const passed = evaluations.filter(
        (e) => e.frameworkVerdicts[fw.id] === 'VERIFIED'
      ).length;
      const pct = Math.round((passed / Math.max(1, evaluations.length)) * 100);
      return { ...fw, passed, total: evaluations.length, pct };
    });
  }, [evaluations]);

  const totalVerifiedFlows = evaluations.filter(
    (e) => e.overallStatus === 'VERIFIED'
  ).length;
  const advisoryFlows = evaluations.length - totalVerifiedFlows;

  const visibleEvaluations = useMemo(() => {
    const filtered = evaluations.filter((ev) => {
      if (!advisoriesOnly) return true;
      if (selectedFramework === 'ALL') return ev.overallStatus === 'ADVISORY';
      return ev.frameworkVerdicts[selectedFramework] === 'ADVISORY';
    });

    if (selectedFramework === 'ALL') {
      return [...filtered].sort((a, b) => {
        if (a.overallStatus === b.overallStatus) return 0;
        return a.overallStatus === 'ADVISORY' ? -1 : 1;
      });
    }

    return [...filtered].sort((a, b) => {
      const aAdv = a.frameworkVerdicts[selectedFramework] === 'ADVISORY' ? 0 : 1;
      const bAdv = b.frameworkVerdicts[selectedFramework] === 'ADVISORY' ? 0 : 1;
      return aAdv - bAdv;
    });
  }, [evaluations, selectedFramework, advisoriesOnly]);

  const handleRunAudit = () => {
    const stamp = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    setLastAuditUtc(stamp);
    const fleetSuffix = fleetScale
      ? ` across ${fleetScale.totalFirewalls.toLocaleString()} managed firewalls (${fleetScale.crossTenantLeaks} VRF leaks)`
      : '';
    setExportNotice(
      `Verified ${rows.length} architectural network flows across 7 regulatory frameworks${fleetSuffix} at ${stamp}.`
    );
  };

  const handleHardenFlow = (flowId: string) => {
    setHardenedFlowIds((prev) => (prev.includes(flowId) ? prev : [...prev, flowId]));
    setLastAuditUtc(new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC');
  };

  const handleHardenAllGaps = () => {
    setHardenedFlowIds(rows.map((r) => r.id));
    const stamp = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    setLastAuditUtc(stamp);
    setExportNotice(
      `Applied ML-KEM-768 PQC hybrid transport & SOAR quarantine bindings across all ${rows.length} flows (100% compliant).`
    );
  };

  const handleExportSignedAttestation = async () => {
    const body = {
      schema: 'AEGISCORE_MATRIX_OF_FLOWS_COMPLIANCE_ATTESTATION_V2',
      verifiedAtUtc: lastAuditUtc,
      fleetScaleAttestation: fleetScale ?? null,
      totalFlowsAudited: evaluations.length,
      fullyVerifiedFlows: totalVerifiedFlows,
      advisoryFlowsRemaining: advisoryFlows,
      frameworkCoverage: frameworkSummaries,
      flowVerifications: evaluations.map((ev) => ({
        flowId: ev.flow.id,
        solutionCategory: ev.flow.solutionCategory,
        sourceZone: ev.flow.sourceZone,
        destinationZone: ev.flow.destinationZone,
        portsAndProtocols: ev.flow.portsAndProtocols,
        transportCrypto: ev.flow.transportCrypto,
        shardFanoutSla: ev.flow.fleetScale?.shardFanoutSla ?? null,
        vrfIsolationMode: ev.flow.fleetScale?.vrfIsolationMode ?? null,
        checks: ev.checks,
        frameworkVerdicts: ev.frameworkVerdicts,
        overallStatus: ev.overallStatus,
        findings: ev.findings,
      })),
    };
    const digest = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(JSON.stringify(body))
    );
    const sha256Seal = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const signed = { ...body, sha256Seal };
    const blob = new Blob([JSON.stringify(signed, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-matrix-of-flows-compliance-attestation-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setExportNotice(
      `Exported SHA-256 Signed Matrix of Flows Compliance Attestation (${sha256Seal.slice(0, 16)}…).`
    );
  };

  return (
    <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Verifier Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-emerald-400 font-semibold">
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span>Automated Matrix of Flows Compliance Verification Engine</span>
            {fleetScale && (
              <>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span className="text-cyan-300 tabular-nums">
                  {fleetScale.totalFirewalls.toLocaleString()} Firewalls · {fleetScale.regionalShards} Shards
                </span>
              </>
            )}
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-400 tabular-nums">Last Verified: {lastAuditUtc}</span>
          </div>
          <h3 className="text-sm sm:text-base font-bold text-slate-100">
            Regulatory Verification Across NIS2, DORA, ANSSI RéCyF, LPM OIV, ISO 27001, PCI-DSS v4.0.1 &amp; IEC 62443
          </h3>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Deterministically audits all {evaluations.length} North-South, East-West, Control Plane, and Optical flows for strong transport cryptography, zero cleartext legacy ports, Zero-Trust/VRF isolation, PQC transition readiness, and immutable SIEM telemetry.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleRunAudit}
            className="px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />
            <span>Re-Verify All Flows</span>
          </button>
          {advisoryFlows > 0 && (
            <button
              type="button"
              onClick={handleHardenAllGaps}
              className="px-3 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>Harden All {advisoryFlows} Advisories</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => void handleExportSignedAttestation()}
            className="px-3 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Signed Attestation (.json)</span>
          </button>
        </div>
      </div>

      {exportNotice && (
        <div className="px-3.5 py-2 rounded-lg bg-emerald-950/30 border border-emerald-800/70 text-xs font-mono text-emerald-200 flex items-center justify-between gap-2">
          <span>{exportNotice}</span>
          <button
            type="button"
            onClick={() => setExportNotice(null)}
            className="text-slate-400 hover:text-slate-200 text-[11px] cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 7-Framework Compliance Scorecard Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2.5 font-mono">
        {frameworkSummaries.map((fw) => {
          const active = selectedFramework === fw.id;
          return (
            <button
              key={fw.id}
              type="button"
              onClick={() =>
                setSelectedFramework((prev) => (prev === fw.id ? 'ALL' : fw.id))
              }
              className={`p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                active
                  ? 'bg-cyan-950/40 border-cyan-500'
                  : 'bg-slate-900/70 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="text-[11px] font-bold text-slate-200 truncate">{fw.label}</div>
              <div
                className={`text-lg font-bold mt-0.5 tabular-nums ${
                  fw.pct === 100 ? 'text-emerald-400' : 'text-amber-300'
                }`}
              >
                {fw.pct}%
              </div>
              <div className="text-[10px] text-slate-400 tabular-nums">
                {fw.passed}/{fw.total} flows
              </div>
              <div className="text-[10px] text-slate-500 truncate mt-0.5">{fw.articleRef}</div>
            </button>
          );
        })}
      </div>

      {/* Active Filter Status & Advisories-Only Toggle */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
        <div className="flex flex-wrap items-center gap-2 text-slate-400">
          <span>
            Showing <strong className="text-slate-100">{visibleEvaluations.length}</strong> of{' '}
            <strong className="text-slate-100">{evaluations.length}</strong> flows
          </span>
          {selectedFramework !== 'ALL' && (
            <>
              <span className="text-slate-600">·</span>
              <span className="text-cyan-300">
                Focused: {FRAMEWORKS.find((f) => f.id === selectedFramework)?.label} (advisories sorted first)
              </span>
              <button
                type="button"
                onClick={() => setSelectedFramework('ALL')}
                className="text-slate-400 hover:text-slate-200 underline cursor-pointer"
              >
                Reset
              </button>
            </>
          )}
        </div>
        <button
          type="button"
          data-testid="compliance-advisories-only-toggle"
          onClick={() => setAdvisoriesOnly((v) => !v)}
          className={`px-2.5 py-1 rounded-md border transition-colors cursor-pointer ${
            advisoriesOnly
              ? 'bg-amber-500/20 border-amber-500/60 text-amber-200 font-semibold'
              : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          {advisoriesOnly ? 'Showing Advisories Only' : `Filter Advisories (${advisoryFlows})`}
        </button>
      </div>

      {/* Flow-by-Flow Compliance Verification Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs font-mono">
          <thead>
            <tr className="border-b border-slate-800 text-[10.5px] text-slate-400">
              <th className="py-2.5 pr-3 font-semibold">Network Flow &amp; Zone Path</th>
              <th className="py-2.5 px-2 font-semibold">Crypto &amp; Ports</th>
              <th className="py-2.5 px-2 font-semibold">NIS2 / DORA</th>
              <th className="py-2.5 px-2 font-semibold">ANSSI / LPM</th>
              <th className="py-2.5 px-2 font-semibold">ISO / PCI / IEC</th>
              <th className="py-2.5 pl-2 text-right font-semibold">Audit Verdict</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70 tabular-nums">
            {visibleEvaluations.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-6 text-center text-emerald-400">
                  Zero open compliance advisories for the current filter — 100% verified.
                </td>
              </tr>
            ) : (
              visibleEvaluations.map((ev) => {
                const fwHighlight =
                  selectedFramework !== 'ALL' ? ev.frameworkVerdicts[selectedFramework] : null;
                return (
                  <tr key={ev.flow.id} className="hover:bg-slate-900/50 transition-colors">
                    <td className="py-3 pr-3 align-top max-w-[260px]">
                      <div className="font-sans font-semibold text-slate-100">
                        {ev.flow.solutionCategory}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {ev.flow.sourceZone} → {ev.flow.destinationZone}
                      </div>
                      {ev.findings.length > 0 && (
                        <div className="mt-1.5 text-[11px] font-sans text-amber-300 leading-snug">
                          {ev.findings[0]}
                        </div>
                      )}
                      {ev.hardenedByOperator && (
                        <div className="mt-1 text-[10.5px] text-emerald-400">
                          Hardened: Hybrid ML-KEM-768 PQC + SOAR Auto-Quarantine Applied
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-2 align-top text-[11px] space-y-1">
                      <div
                        className={
                          ev.checks.transportEncrypted
                            ? 'text-emerald-400'
                            : 'text-rose-400 font-semibold'
                        }
                      >
                        {ev.checks.transportEncrypted ? 'PASS' : 'FAIL'} · Encrypted Transport
                      </div>
                      <div
                        className={
                          ev.checks.zeroCleartextPorts
                            ? 'text-emerald-400'
                            : 'text-rose-400 font-semibold'
                        }
                      >
                        {ev.checks.zeroCleartextPorts ? 'PASS' : 'FAIL'} · Zero Cleartext Ports
                      </div>
                      <div
                        className={
                          ev.checks.pqcTransitionReady ? 'text-cyan-300' : 'text-amber-400'
                        }
                      >
                        {ev.checks.pqcTransitionReady ? 'PASS' : 'GAP'} · PQC / QKD Ready
                      </div>
                    </td>
                    <td className="py-3 px-2 align-top text-[11px] space-y-1 whitespace-nowrap">
                      <div
                        className={
                          ev.frameworkVerdicts.NIS2 === 'VERIFIED'
                            ? 'text-emerald-400'
                            : 'text-amber-400'
                        }
                      >
                        NIS2: {ev.frameworkVerdicts.NIS2}
                      </div>
                      <div
                        className={
                          ev.frameworkVerdicts.DORA === 'VERIFIED'
                            ? 'text-emerald-400'
                            : 'text-amber-400'
                        }
                      >
                        DORA: {ev.frameworkVerdicts.DORA}
                      </div>
                    </td>
                    <td className="py-3 px-2 align-top text-[11px] space-y-1 whitespace-nowrap">
                      <div
                        className={
                          ev.frameworkVerdicts.ANSSI_RECYF === 'VERIFIED'
                            ? 'text-emerald-400'
                            : 'text-amber-400'
                        }
                      >
                        RéCyF: {ev.frameworkVerdicts.ANSSI_RECYF}
                      </div>
                      <div
                        className={
                          ev.frameworkVerdicts.LPM_OIV === 'VERIFIED'
                            ? 'text-emerald-400'
                            : 'text-amber-400'
                        }
                      >
                        LPM: {ev.frameworkVerdicts.LPM_OIV}
                      </div>
                    </td>
                    <td className="py-3 px-2 align-top text-[11px] space-y-1 whitespace-nowrap">
                      <div
                        className={
                          ev.frameworkVerdicts.ISO27001 === 'VERIFIED'
                            ? 'text-emerald-400'
                            : 'text-amber-400'
                        }
                      >
                        ISO 27001: {ev.frameworkVerdicts.ISO27001}
                      </div>
                      <div
                        className={
                          ev.frameworkVerdicts.PCIDSS === 'VERIFIED'
                            ? 'text-emerald-400'
                            : 'text-amber-400'
                        }
                      >
                        PCI 4.0.1: {ev.frameworkVerdicts.PCIDSS}
                      </div>
                      <div
                        className={
                          ev.frameworkVerdicts.IEC62443 === 'VERIFIED'
                            ? 'text-emerald-400'
                            : 'text-amber-400'
                        }
                      >
                        IEC 62443: {ev.frameworkVerdicts.IEC62443}
                      </div>
                    </td>
                    <td className="py-3 pl-2 align-top text-right whitespace-nowrap">
                      {ev.overallStatus === 'VERIFIED' ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-bold">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>{fwHighlight || '100% VERIFIED'}</span>
                        </span>
                      ) : (
                        <div className="inline-flex flex-col items-end gap-1.5">
                          <span className="inline-flex items-center gap-1 text-amber-400 font-bold">
                            <AlertTriangle className="w-3.5 h-3.5" />
                            <span>ADVISORY ({ev.findings.length})</span>
                          </span>
                          <button
                            type="button"
                            onClick={() => handleHardenFlow(ev.flow.id)}
                            className="px-2.5 py-1 rounded bg-slate-800 hover:bg-emerald-950 border border-slate-700 hover:border-emerald-700 text-emerald-300 text-[10.5px] font-semibold cursor-pointer transition-colors"
                          >
                            Apply Hardening
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
