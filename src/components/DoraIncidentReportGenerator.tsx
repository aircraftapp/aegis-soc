import React, { useMemo, useState } from 'react';
import {
  FileText,
  Download,
  FileJson,
  CheckCircle2,
  ShieldCheck,
  Clock,
  Activity,
  Workflow,
  ClipboardList,
  Bot,
  UserCheck,
} from 'lucide-react';
import {
  EdrSensor,
  FirewallNode,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';
import {
  ComplianceAuditLogEntry,
  INITIAL_COMPLIANCE_AUDIT_LOG_30D,
} from '../data/complianceAuditLogData';
import {
  DORA_AUTHORITY_META,
  DORA_CLASSIFICATION_META,
  DORA_STAGE_META,
  DoraCompetentAuthority,
  DoraIncidentClassification,
  DoraReportSections,
  DoraReportStage,
  exportDoraIncidentReportJson,
  exportDoraIncidentReportPdf,
  synthesizeDoraIncidentDossier,
} from '../utils/doraIncidentReportPdf';

interface DoraIncidentReportGeneratorProps {
  selectedPeriod: '7D' | '30D' | 'Q4_2026';
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents: TelemetryEvent[];
  playbooks: SoarPlaybook[];
  auditLogEntries?: ComplianceAuditLogEntry[];
  onReportGenerated?: (notice: string) => void;
}

export const DoraIncidentReportGenerator: React.FC<DoraIncidentReportGeneratorProps> = ({
  selectedPeriod,
  firewalls,
  edrSensors,
  telemetryEvents,
  playbooks,
  auditLogEntries = INITIAL_COMPLIANCE_AUDIT_LOG_30D,
  onReportGenerated,
}) => {
  const [stage, setStage] = useState<DoraReportStage>('INITIAL_4H');
  const [authority, setAuthority] = useState<DoraCompetentAuthority>('ACPR_AMF_FR');
  const [classification, setClassification] =
    useState<DoraIncidentClassification>('MAJOR_ICT_ART18');
  const [entityName, setEntityName] = useState<string>('AegisCore Sovereign Financial Clearing SA');
  const [entityLei, setEntityLei] = useState<string>('549300AEGISCORE99EU42');
  const [reportingOfficer, setReportingOfficer] = useState<string>(
    'Marcus Chen — Tier-3 SOC Lead / CISO Delegate'
  );
  const [incidentTitle, setIncidentTitle] = useState<string>(
    'Multi-Vector Perimeter C2 Beaconing & Autonomous SOAR Containment Event'
  );
  const [sections, setSections] = useState<DoraReportSections>({
    includeTelemetrySummary: true,
    includePlaybookEfficacy: true,
    includeAuditLog30d: true,
    includeRootCauseAnnex: true,
  });
  const [previewTab, setPreviewTab] = useState<'telemetry' | 'playbooks' | 'audit'>('telemetry');
  const [exportReceipt, setExportReceipt] = useState<{
    format: 'PDF' | 'JSON';
    fileName: string;
    refId: string;
    exportedAtUtc: string;
  } | null>(null);

  const dossier = useMemo(
    () =>
      synthesizeDoraIncidentDossier({
        config: {
          stage,
          authority,
          classification,
          entityName: entityName.trim() || 'AegisCore Sovereign Financial Clearing SA',
          entityLei: entityLei.trim() || '549300AEGISCORE99EU42',
          reportingOfficer: reportingOfficer.trim() || 'SOC Compliance Officer',
          incidentTitle: incidentTitle.trim() || 'Major ICT Incident Notification',
          reportingWindow: selectedPeriod.replace('_', ' '),
        },
        telemetryEvents,
        playbooks,
        auditLogEntries,
        firewalls,
        edrSensors,
      }),
    [
      stage,
      authority,
      classification,
      entityName,
      entityLei,
      reportingOfficer,
      incidentTitle,
      selectedPeriod,
      telemetryEvents,
      playbooks,
      auditLogEntries,
      firewalls,
      edrSensors,
    ]
  );

  const activeSectionCount = Object.values(sections).filter(Boolean).length;

  const handleGeneratePdf = () => {
    const fileName = exportDoraIncidentReportPdf(dossier, sections);
    const nowUtc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    setExportReceipt({
      format: 'PDF',
      fileName,
      refId: dossier.reportRefId,
      exportedAtUtc: nowUtc,
    });
    onReportGenerated?.(
      `Generated regulatory DORA Incident Report PDF (${fileName}) synthesizing ${dossier.telemetrySynthesis.totalEvents} telemetry events, ${dossier.playbookEfficacy.rows.length} SOAR playbooks, and ${dossier.auditTrail.total30d} 30-day audit records.`
    );
  };

  const handleGenerateJson = () => {
    const fileName = exportDoraIncidentReportJson(dossier, sections);
    const nowUtc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    setExportReceipt({
      format: 'JSON',
      fileName,
      refId: dossier.reportRefId,
      exportedAtUtc: nowUtc,
    });
    onReportGenerated?.(
      `Exported structured ESA-ready DORA Incident Report JSON (${fileName}).`
    );
  };

  return (
    <section
      aria-label="DORA Compliance Incident Report Generator"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header & Export Actions */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <FileText className="w-4 h-4 text-emerald-400 shrink-0" />
            <h2 className="text-base font-semibold text-slate-100">
              DORA Compliance Incident Report Generator (EU 2022/2554 Art. 19)
            </h2>
          </div>
          <p className="text-xs text-slate-400">
            Synthesizes live incident telemetry, automated SOAR playbook efficacy, and the 30-day compliance audit trail into a regulatory-ready supervisory submission dossier.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs shrink-0">
          <button
            type="button"
            disabled={activeSectionCount === 0}
            onClick={handleGeneratePdf}
            className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 text-slate-950 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
          >
            <Download className="w-4 h-4 shrink-0" />
            <span>Generate Regulatory PDF</span>
          </button>

          <button
            type="button"
            disabled={activeSectionCount === 0}
            onClick={handleGenerateJson}
            className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 disabled:opacity-40 text-cyan-300 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
          >
            <FileJson className="w-3.5 h-3.5 shrink-0" />
            <span>Export ESA JSON</span>
          </button>
        </div>
      </div>

      {/* 2-Column Workspace: Filing Parameters (Left) + Synthesized Live Dossier Preview (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left: Regulatory Filing Configuration */}
        <div className="xl:col-span-5 space-y-4">
          {/* Statutory Stage Segmented Control */}
          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300 block">
              Statutory Notification Stage (DORA Art. 19(4))
            </label>
            <div
              className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px]"
              role="group"
              aria-label="DORA notification stage"
            >
              {(Object.keys(DORA_STAGE_META) as DoraReportStage[]).map((key) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setStage(key)}
                  className={`px-2 py-1.5 rounded-md transition-colors whitespace-nowrap truncate cursor-pointer ${
                    stage === key
                      ? 'bg-emerald-950 text-emerald-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {DORA_STAGE_META[key].shortLabel}
                </button>
              ))}
            </div>
            <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
              <Clock className="w-3 h-3 text-emerald-400 shrink-0" />
              <span>{dossier.statutoryDeadline}</span>
            </div>
          </div>

          {/* Competent Authority & Classification */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-1 gap-3">
            <div className="space-y-1">
              <label
                htmlFor="dora-authority-select"
                className="text-xs font-medium text-slate-300 block"
              >
                Supervisory / Competent Authority
              </label>
              <select
                id="dora-authority-select"
                value={authority}
                onChange={(e) => setAuthority(e.target.value as DoraCompetentAuthority)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
              >
                {(Object.keys(DORA_AUTHORITY_META) as DoraCompetentAuthority[]).map((key) => (
                  <option key={key} value={key}>
                    {DORA_AUTHORITY_META[key]}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <label
                htmlFor="dora-classification-select"
                className="text-xs font-medium text-slate-300 block"
              >
                Incident Classification (Art. 18)
              </label>
              <select
                id="dora-classification-select"
                value={classification}
                onChange={(e) =>
                  setClassification(e.target.value as DoraIncidentClassification)
                }
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
              >
                {(Object.keys(DORA_CLASSIFICATION_META) as DoraIncidentClassification[]).map(
                  (key) => (
                    <option key={key} value={key}>
                      {DORA_CLASSIFICATION_META[key]}
                    </option>
                  )
                )}
              </select>
            </div>
          </div>

          {/* Entity & Incident Metadata Inputs */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="dora-entity-name" className="text-xs font-medium text-slate-300 block">
                Reporting Entity Name
              </label>
              <input
                id="dora-entity-name"
                type="text"
                value={entityName}
                onChange={(e) => setEntityName(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="dora-entity-lei" className="text-xs font-medium text-slate-300 block">
                Legal Entity Identifier (LEI)
              </label>
              <input
                id="dora-entity-lei"
                type="text"
                value={entityLei}
                onChange={(e) => setEntityLei(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-cyan-300 focus:outline-none focus:border-emerald-500"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label htmlFor="dora-incident-title" className="text-xs font-medium text-slate-300 block">
              Formal Incident Summary Title
            </label>
            <input
              id="dora-incident-title"
              type="text"
              value={incidentTitle}
              onChange={(e) => setIncidentTitle(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="dora-officer" className="text-xs font-medium text-slate-300 block">
              Attesting Reporting Officer
            </label>
            <input
              id="dora-officer"
              type="text"
              value={reportingOfficer}
              onChange={(e) => setReportingOfficer(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
            />
          </div>

          {/* Synthesized Annexes Checkboxes */}
          <div className="pt-3 border-t border-slate-800 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-slate-300">Included Regulatory Sections</span>
              <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                {activeSectionCount}/4 selected
              </span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs text-slate-300">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={sections.includeTelemetrySummary}
                  onChange={(e) =>
                    setSections((s) => ({ ...s, includeTelemetrySummary: e.target.checked }))
                  }
                  className="rounded border-slate-700 bg-slate-950 text-emerald-400"
                />
                <span>Incident Telemetry Summary</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={sections.includePlaybookEfficacy}
                  onChange={(e) =>
                    setSections((s) => ({ ...s, includePlaybookEfficacy: e.target.checked }))
                  }
                  className="rounded border-slate-700 bg-slate-950 text-emerald-400"
                />
                <span>SOAR Playbook Efficacy</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={sections.includeAuditLog30d}
                  onChange={(e) =>
                    setSections((s) => ({ ...s, includeAuditLog30d: e.target.checked }))
                  }
                  className="rounded border-slate-700 bg-slate-950 text-emerald-400"
                />
                <span>30-Day Compliance Audit Log</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={sections.includeRootCauseAnnex}
                  onChange={(e) =>
                    setSections((s) => ({ ...s, includeRootCauseAnnex: e.target.checked }))
                  }
                  className="rounded border-slate-700 bg-slate-950 text-emerald-400"
                />
                <span>Root-Cause &amp; Remediation</span>
              </label>
            </div>
          </div>

          {exportReceipt && (
            <div className="p-3 rounded-lg bg-emerald-950/40 border border-emerald-800/80 text-xs font-mono space-y-1">
              <div className="flex items-center gap-1.5 text-emerald-300 font-semibold">
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                <span>DORA {exportReceipt.format} Dossier Exported</span>
              </div>
              <div className="text-slate-200 break-all">{exportReceipt.fileName}</div>
              <div className="text-[11px] text-slate-400 tabular-nums">
                Ref {exportReceipt.refId} · {exportReceipt.exportedAtUtc}
              </div>
            </div>
          )}
        </div>

        {/* Right: Formal Synthesized Regulatory Document Preview */}
        <div className="xl:col-span-7 rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-4">
          {/* Document Masthead */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div className="space-y-0.5 min-w-0">
              <div className="text-xs font-mono text-emerald-400 font-semibold">
                {dossier.reportRefId} · {DORA_STAGE_META[stage].shortLabel}
              </div>
              <div className="text-sm font-semibold text-slate-100 truncate">
                {dossier.config.incidentTitle}
              </div>
              <div className="text-[11px] font-mono text-slate-400 truncate">
                {dossier.config.entityName} · LEI {dossier.config.entityLei}
              </div>
            </div>
            <div className="text-xs font-mono text-emerald-400 inline-flex items-center gap-1.5 shrink-0">
              <ShieldCheck className="w-4 h-4" />
              <span>Art. 19 Schema Valid</span>
            </div>
          </div>

          {/* 4 Synthesized Regulatory KPI Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono">
            <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
              <div className="text-[10px] text-slate-500">Telemetry Events</div>
              <div className="text-lg font-bold text-cyan-300 tabular-nums mt-0.5">
                {dossier.telemetrySynthesis.totalEvents}
              </div>
              <div className="text-[10px] text-slate-400 tabular-nums">
                {dossier.telemetrySynthesis.criticalCount} crit ·{' '}
                {dossier.telemetrySynthesis.containmentRatePct}% contained
              </div>
            </div>

            <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
              <div className="text-[10px] text-slate-500">Playbook Efficacy</div>
              <div className="text-lg font-bold text-emerald-400 tabular-nums mt-0.5">
                {dossier.playbookEfficacy.compositeEfficacyPct}%
              </div>
              <div className="text-[10px] text-slate-400 tabular-nums">
                {dossier.playbookEfficacy.automatedStepRatioPct}% auto ·{' '}
                {dossier.playbookEfficacy.meanContainmentSec}s MTTC
              </div>
            </div>

            <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
              <div className="text-[10px] text-slate-500">30d Audit Actions</div>
              <div className="text-lg font-bold text-slate-100 tabular-nums mt-0.5">
                {dossier.auditTrail.total30d}
              </div>
              <div className="text-[10px] text-slate-400 tabular-nums">
                {dossier.auditTrail.aiAgentActions} AI · {dossier.auditTrail.socEngineerActions} SOC
              </div>
            </div>

            <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
              <div className="text-[10px] text-slate-500">Fleet Availability</div>
              <div className="text-lg font-bold text-emerald-400 tabular-nums mt-0.5">
                {dossier.fleetPosture.compositeAvailabilityPct}%
              </div>
              <div className="text-[10px] text-slate-400 tabular-nums">
                {dossier.fleetPosture.onlineFirewalls}/{dossier.fleetPosture.totalFirewalls} FW ·{' '}
                {dossier.fleetPosture.onlineSensors}/{dossier.fleetPosture.totalSensors} EDR
              </div>
            </div>
          </div>

          {/* Interactive Preview Section Switcher */}
          <div
            className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-900 border border-slate-800 font-mono text-xs"
            role="tablist"
            aria-label="Preview synthesized DORA report sections"
          >
            <button
              type="button"
              role="tab"
              aria-selected={previewTab === 'telemetry'}
              onClick={() => setPreviewTab('telemetry')}
              className={`px-3 py-1.5 rounded-md inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer ${
                previewTab === 'telemetry'
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Activity className="w-3.5 h-3.5" />
              <span>Telemetry &amp; Materiality</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={previewTab === 'playbooks'}
              onClick={() => setPreviewTab('playbooks')}
              className={`px-3 py-1.5 rounded-md inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer ${
                previewTab === 'playbooks'
                  ? 'bg-slate-800 text-emerald-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Workflow className="w-3.5 h-3.5" />
              <span>Playbook Efficacy ({dossier.playbookEfficacy.rows.length})</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={previewTab === 'audit'}
              onClick={() => setPreviewTab('audit')}
              className={`px-3 py-1.5 rounded-md inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer ${
                previewTab === 'audit'
                  ? 'bg-slate-800 text-slate-100 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <ClipboardList className="w-3.5 h-3.5" />
              <span>Compliance Audit Trail ({dossier.auditTrail.total30d})</span>
            </button>
          </div>

          {/* Preview Body */}
          {previewTab === 'telemetry' && (
            <div className="space-y-3">
              <div className="divide-y divide-slate-800/80">
                {dossier.materialityCriteria.map((item) => (
                  <div
                    key={item.criterion}
                    className="py-2.5 first:pt-0 last:pb-0 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                  >
                    <div className="space-y-0.5">
                      <div className="text-xs font-semibold text-slate-200">
                        {item.criterion}{' '}
                        <span className="font-mono text-[11px] font-normal text-slate-500">
                          · {item.articleRef}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400">{item.observedEvidence}</div>
                    </div>
                    <span
                      className={`text-[11px] font-mono font-semibold shrink-0 ${
                        item.thresholdMet ? 'text-emerald-400' : 'text-slate-400'
                      }`}
                    >
                      {item.thresholdMet ? 'ATTESTED' : 'MONITORED'}
                    </span>
                  </div>
                ))}
              </div>

              {dossier.telemetrySynthesis.impactedPlatforms.length > 0 && (
                <div className="pt-2 border-t border-slate-800 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-mono text-slate-400">
                  <span className="text-slate-500">Platform Telemetry Distribution:</span>
                  {dossier.telemetrySynthesis.impactedPlatforms.slice(0, 5).map((p) => (
                    <span key={p.platform} className="tabular-nums">
                      <strong className="text-slate-200">{p.platform}</strong> {p.count} (
                      {p.criticalHigh} high+)
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {previewTab === 'playbooks' && (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-[10px] text-slate-500">
                    <th className="py-2 pr-3">Playbook</th>
                    <th className="py-2 px-2 text-right">Auto Steps</th>
                    <th className="py-2 px-2 text-right">Est. MTTC</th>
                    <th className="py-2 pl-2 text-right">Efficacy</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {dossier.playbookEfficacy.rows.map((pb) => (
                    <tr key={pb.playbookId}>
                      <td className="py-2.5 pr-3">
                        <div className="text-slate-100 font-semibold">{pb.playbookId}</div>
                        <div className="text-[11px] font-sans text-slate-400">{pb.title}</div>
                      </td>
                      <td className="py-2.5 px-2 text-right text-slate-300 tabular-nums">
                        {pb.automatedSteps}/{pb.totalSteps}
                      </td>
                      <td className="py-2.5 px-2 text-right text-cyan-300 tabular-nums">
                        {pb.estimatedContainmentSec}s
                      </td>
                      <td className="py-2.5 pl-2 text-right text-emerald-400 font-bold tabular-nums">
                        {pb.efficacyScorePct}%
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {previewTab === 'audit' && (
            <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
              {dossier.auditTrail.entries.slice(0, 8).map((entry) => (
                <div
                  key={entry.id}
                  className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="text-slate-200 font-semibold">
                      {entry.actionType.replace(/_/g, ' ')} · {entry.targetAsset}
                    </span>
                    <span className="text-slate-400 tabular-nums">
                      {entry.timestampUtc.replace('T', ' ')}
                    </span>
                  </div>
                  <div className="text-xs text-slate-400">{entry.summary}</div>
                  <div className="flex items-center justify-between gap-2 text-[10px] font-mono text-slate-500">
                    <span className="inline-flex items-center gap-1 text-slate-300">
                      {entry.actorType === 'AI_AGENT' ? (
                        <Bot className="w-3 h-3 text-cyan-400" />
                      ) : (
                        <UserCheck className="w-3 h-3 text-emerald-400" />
                      )}
                      <span>{entry.actorId}</span>
                      <span className="text-slate-500">· {entry.actorName}</span>
                    </span>
                    <span className="text-emerald-400">{entry.outcome}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
