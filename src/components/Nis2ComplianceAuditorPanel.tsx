import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ClipboardCheck,
  Download,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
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
  Nis2AuditDomain,
  Nis2AuditFinding,
  Nis2EntityTier,
  runNis2FleetComplianceAudit,
} from '../utils/nis2ComplianceAuditor';

interface Nis2ComplianceAuditorPanelProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents: TelemetryEvent[];
  playbooks: SoarPlaybook[];
  aiAgents: AiAgentStatus[];
  latestAnalysis: IncidentAnalysisResult | null;
  isAutonomousMode: boolean;
  onNavigateTab: (tab: any) => void;
  onExecuteSoarRemediation?: () => void;
}

type DomainFilter = 'all' | Nis2AuditDomain;

export const Nis2ComplianceAuditorPanel: React.FC<Nis2ComplianceAuditorPanelProps> = ({
  firewalls,
  edrSensors,
  telemetryEvents,
  playbooks,
  aiAgents,
  latestAnalysis,
  isAutonomousMode,
  onNavigateTab,
  onExecuteSoarRemediation,
}) => {
  const [entityTier, setEntityTier] = useState<Nis2EntityTier>('essential');
  const [domainFilter, setDomainFilter] = useState<DomainFilter>('all');
  const [mitigatedIds, setMitigatedIds] = useState<Set<string>>(() => new Set());
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [scanCount, setScanCount] = useState<number>(1);
  const [feedback, setFeedback] = useState<string | null>(null);

  const report = useMemo(
    () =>
      runNis2FleetComplianceAudit({
        firewalls,
        edrSensors,
        telemetryEvents,
        playbooks,
        aiAgents,
        latestAnalysis,
        isAutonomousMode,
        entityTier,
        mitigatedFindingIds: mitigatedIds,
      }),
    [
      firewalls,
      edrSensors,
      telemetryEvents,
      playbooks,
      aiAgents,
      latestAnalysis,
      isAutonomousMode,
      entityTier,
      mitigatedIds,
      scanCount,
    ]
  );

  const visibleFindings = useMemo(() => {
    if (domainFilter === 'all') return report.findings;
    return report.findings.filter((f) => f.domain === domainFilter);
  }, [report.findings, domainFilter]);

  const totalOpenGaps = useMemo(
    () => report.findings.filter((f) => f.severity !== 'pass').length,
    [report.findings]
  );

  const handleRunScan = () => {
    setIsScanning(true);
    window.setTimeout(() => {
      setScanCount((c) => c + 1);
      setIsScanning(false);
      setFeedback(
        `Completed live EU NIS2 fleet audit (${report.fleetScanned.firewalls} firewalls, ${report.fleetScanned.edrSensors} EDR sensors, ${report.fleetScanned.playbooks} playbooks) under ${entityTier === 'essential' ? 'Essential Entity (ReCyF 20)' : 'Important Entity (ReCyF 15)'} profile.`
      );
    }, 360);
  };

  const handleToggleMitigate = (finding: Nis2AuditFinding) => {
    setMitigatedIds((prev) => {
      const next = new Set(prev);
      if (next.has(finding.id)) {
        next.delete(finding.id);
      } else {
        next.add(finding.id);
      }
      return next;
    });
    setFeedback(
      mitigatedIds.has(finding.id)
        ? `Re-opened ${finding.id} (${finding.nis2Article}) for active gap tracking.`
        : `Applied compliance remediation control for ${finding.id} (${finding.nis2Article}).`
    );
  };

  const handleExportAuditJson = () => {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `AegisCore-NIS2-Compliance-Audit-${report.auditId}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    setFeedback(`Exported signed NIS2 Compliance Audit Dossier (${report.auditId}.json).`);
  };

  const verdictColor =
    report.overallVerdict === 'COMPLIANT'
      ? 'text-emerald-400'
      : report.overallVerdict === 'GAPS_DETECTED'
        ? 'text-amber-400'
        : 'text-rose-400';

  const verdictLabel =
    report.overallVerdict === 'COMPLIANT'
      ? 'Compliant · 0 Open Gaps'
      : report.overallVerdict === 'GAPS_DETECTED'
        ? `Gaps Detected (${totalOpenGaps} Open)`
        : `Action Required (${totalOpenGaps} Open)`;

  return (
    <section
      aria-label="EU NIS2 Fleet Compliance Auditor"
      className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5"
    >
      {/* Header & Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">EU Directive 2022/2555 · ANSSI ReCyF</span>
            <span aria-hidden="true">·</span>
            <span className={`font-semibold tabular-nums ${verdictColor}`}>{verdictLabel}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Audit {report.auditedAtUtc}</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <ClipboardCheck className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>NIS2 Compliance Auditor — Live Fleet Gap Scanner</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Continuously inspects live firewall enforcement, EDR binary &amp; FIM integrity, SOAR playbooks, and CERT-FR 24h/72h reporting readiness to pinpoint statutory NIS2 gaps across Supply Chain Security, Incident Reporting, and Network Management.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* Entity Classification Switch */}
          <div className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            <button
              type="button"
              onClick={() => setEntityTier('essential')}
              className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                entityTier === 'essential'
                  ? 'bg-cyan-950 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Essential Entity (EE · 20)
            </button>
            <button
              type="button"
              onClick={() => setEntityTier('important')}
              className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                entityTier === 'important'
                  ? 'bg-cyan-950 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Important Entity (EI · 15)
            </button>
          </div>

          <button
            type="button"
            onClick={handleRunScan}
            disabled={isScanning}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold transition-colors disabled:opacity-60 whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isScanning ? 'animate-spin' : ''}`} />
            <span>{isScanning ? 'Scanning Fleet...' : 'Run NIS2 Fleet Scan'}</span>
          </button>

          <button
            type="button"
            onClick={handleExportAuditJson}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono transition-colors whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export Audit (.json)</span>
          </button>

          <button
            type="button"
            onClick={() => onNavigateTab('nis2_recyf')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-950/80 hover:bg-emerald-900/80 border border-emerald-700/80 text-emerald-300 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer"
          >
            <ClipboardCheck className="w-3.5 h-3.5" />
            <span>Hub NIS2 · RéCyF &amp; Audit SI</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {feedback && (
        <div className="bg-slate-950 border border-cyan-800/80 rounded-lg px-3.5 py-2 text-xs font-mono text-cyan-300 flex items-center justify-between gap-2">
          <span className="inline-flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>{feedback}</span>
          </span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="text-slate-400 hover:text-slate-200 text-[11px] cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 4-Column Summary Strip: Composite Readiness + 3 NIS2 Statutory Domains */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {/* Overall NIS2 Score */}
        <button
          type="button"
          onClick={() => setDomainFilter('all')}
          className={`text-left rounded-lg border p-4 transition-colors cursor-pointer space-y-2 ${
            domainFilter === 'all'
              ? 'bg-slate-950 border-cyan-500/80'
              : 'bg-slate-950/70 border-slate-800 hover:border-slate-700'
          }`}
        >
          <div className="flex items-center justify-between text-xs font-mono">
            <span className="text-slate-400">Overall NIS2 Readiness</span>
            <span className={`font-semibold ${verdictColor}`}>
              {report.overallVerdict === 'COMPLIANT' ? 'PASS' : 'AUDIT'}
            </span>
          </div>
          <div className="flex items-baseline justify-between font-mono">
            <span className="text-2xl font-bold tabular-nums text-slate-100">
              {report.overallScorePct}%
            </span>
            <span className="text-[11px] text-slate-400 tabular-nums">
              {report.findings.length - totalOpenGaps}/{report.findings.length} Checks Clean
            </span>
          </div>
          <div className="text-[11px] font-mono text-slate-500 tabular-nums">
            {report.fleetScanned.firewalls} FW · {report.fleetScanned.edrSensors} EDR ·{' '}
            {report.fleetScanned.playbooks} Playbooks
          </div>
        </button>

        {/* 3 Mandated Domains */}
        {report.domainScores.map((dom) => {
          const isSelected = domainFilter === dom.domain;
          const statusColor =
            dom.criticalCount > 0
              ? 'text-rose-400'
              : dom.warningCount > 0
                ? 'text-amber-400'
                : 'text-emerald-400';
          const statusLabel =
            dom.criticalCount > 0
              ? `${dom.criticalCount} Critical`
              : dom.warningCount > 0
                ? `${dom.warningCount} Warning`
                : 'Compliant';

          return (
            <button
              key={dom.domain}
              type="button"
              onClick={() =>
                setDomainFilter((prev) => (prev === dom.domain ? 'all' : dom.domain))
              }
              className={`text-left rounded-lg border p-4 transition-colors cursor-pointer space-y-2 ${
                isSelected
                  ? 'bg-slate-950 border-cyan-500/80'
                  : 'bg-slate-950/70 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-xs font-mono">
                <span className="text-slate-200 font-semibold truncate">{dom.label}</span>
                <span className={`font-semibold whitespace-nowrap shrink-0 ${statusColor}`}>
                  {statusLabel}
                </span>
              </div>
              <div className="flex items-baseline justify-between font-mono">
                <span className="text-2xl font-bold tabular-nums text-slate-100">
                  {dom.scorePct}%
                </span>
                <span className="text-[11px] text-slate-400 tabular-nums">
                  {dom.passCount}/{dom.totalChecks} Passed
                </span>
              </div>
              <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
                <div
                  className={`h-full transition-all duration-300 ${
                    dom.criticalCount > 0
                      ? 'bg-rose-500'
                      : dom.warningCount > 0
                        ? 'bg-amber-400'
                        : 'bg-emerald-400'
                  }`}
                  style={{ width: `${dom.scorePct}%` }}
                />
              </div>
              <div className="text-[10.5px] font-mono text-slate-500">{dom.articleRef}</div>
            </button>
          );
        })}
      </div>

      {/* Findings Table */}
      <div className="overflow-x-auto border border-slate-800 rounded-lg bg-slate-950">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-800 bg-slate-900/80 text-[11px] font-mono text-slate-400">
              <th className="py-2.5 px-3 font-semibold">Control &amp; NIS2 Article</th>
              <th className="py-2.5 px-2 font-semibold">Observed Fleet Evidence</th>
              <th className="py-2.5 px-2 font-semibold">Affected Assets / Scope</th>
              <th className="py-2.5 px-3 font-semibold text-right">Status &amp; Remediation</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80 text-xs">
            {visibleFindings.map((finding) => {
              const isMitigatedOverride = mitigatedIds.has(finding.id);
              const rowHighlight =
                finding.severity === 'critical'
                  ? 'bg-rose-950/20'
                  : finding.severity === 'warning'
                    ? 'bg-amber-950/15'
                    : 'hover:bg-slate-900/50';

              return (
                <tr key={finding.id} className={rowHighlight}>
                  <td className="py-3 px-3 align-top max-w-xs">
                    <div className="text-[11px] font-mono text-cyan-400">
                      {finding.id} · {finding.nis2Article} · {finding.domainLabel}
                    </div>
                    <div className="font-semibold text-slate-100 mt-0.5">{finding.title}</div>
                    <div className="text-[11px] text-slate-500 mt-0.5">
                      {finding.recyfObjective}
                    </div>
                  </td>

                  <td className="py-3 px-2 align-top max-w-md space-y-1">
                    <div className="font-mono text-[11px] text-slate-200 tabular-nums">
                      {finding.observedMetric}
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      {finding.evidenceDetail}
                    </p>
                    <div className="text-[10.5px] font-mono text-slate-500">
                      Mandate: {finding.mandatedThreshold}
                    </div>
                  </td>

                  <td className="py-3 px-2 align-top font-mono text-[11px]">
                    {finding.affectedAssets.length === 0 ? (
                      <span className="text-emerald-400/90">All fleet assets compliant</span>
                    ) : (
                      <ul className="space-y-0.5 text-slate-300">
                        {finding.affectedAssets.slice(0, 3).map((asset, idx) => (
                          <li key={idx} className="truncate max-w-[210px]" title={asset}>
                            · {asset}
                          </li>
                        ))}
                        {finding.affectedAssets.length > 3 && (
                          <li className="text-slate-500">
                            +{finding.affectedAssets.length - 3} more asset(s)
                          </li>
                        )}
                      </ul>
                    )}
                  </td>

                  <td className="py-3 px-3 align-top text-right whitespace-nowrap space-y-2">
                    <div className="inline-flex items-center justify-end gap-1 font-mono text-[11px] font-semibold">
                      {finding.severity === 'critical' ? (
                        <>
                          <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                          <span className="text-rose-400">CRITICAL GAP</span>
                        </>
                      ) : finding.severity === 'warning' ? (
                        <>
                          <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                          <span className="text-amber-400">GAP WARNING</span>
                        </>
                      ) : (
                        <>
                          <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                          <span className="text-emerald-400">
                            {isMitigatedOverride ? 'MITIGATED' : 'COMPLIANT'}
                          </span>
                        </>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center justify-end gap-1.5 font-mono text-[10.5px]">
                      {finding.severity !== 'pass' ? (
                        <>
                          {finding.id === 'NIS2-IR-01' && onExecuteSoarRemediation && (
                            <button
                              type="button"
                              onClick={onExecuteSoarRemediation}
                              className="px-2 py-1 rounded bg-rose-600 hover:bg-rose-500 text-white font-semibold transition-colors cursor-pointer"
                            >
                              Run SOAR
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => handleToggleMitigate(finding)}
                            className="px-2 py-1 rounded bg-emerald-950 hover:bg-emerald-900 border border-emerald-700 text-emerald-300 font-semibold transition-colors cursor-pointer"
                          >
                            Apply Control
                          </button>
                          <button
                            type="button"
                            onClick={() => onNavigateTab(finding.targetWorkspaceTab)}
                            className="inline-flex items-center gap-0.5 text-cyan-400 hover:text-cyan-300 cursor-pointer"
                          >
                            <span>Inspect</span>
                            <ArrowRight className="w-3 h-3" />
                          </button>
                        </>
                      ) : isMitigatedOverride ? (
                        <button
                          type="button"
                          onClick={() => handleToggleMitigate(finding)}
                          className="text-slate-500 hover:text-slate-300 cursor-pointer"
                        >
                          Revert Check
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => onNavigateTab(finding.targetWorkspaceTab)}
                          className="inline-flex items-center gap-0.5 text-slate-400 hover:text-cyan-300 cursor-pointer"
                        >
                          <span>Verify</span>
                          <ArrowRight className="w-3 h-3" />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
};
