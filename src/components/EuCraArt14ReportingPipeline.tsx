import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Download,
  FileCode2,
  FileJson,
  Plus,
  Send,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { DiagramExportButtons } from './DiagramExportButtons';
import { ArchimateModelSpec } from '../utils/diagramExporters';
import { useI18n } from '../i18n/translations';

interface CraReportingCase {
  id: string;
  title: string;
  cveOrRef: string;
  category: 'EXPLOITED_VULNERABILITY' | 'SEVERE_INCIDENT';
  productComponent: string;
  sbomPurl: string;
  csirtCoordinator: string;
  detectedAtMs: number;
  earlyWarningSubmitted: boolean;
  notification72hSubmitted: boolean;
  finalReportSubmitted: boolean;
  usersNotified: boolean;
  vexStatus: 'affected' | 'fixed' | 'under_investigation';
}

const INITIAL_CRA_CASES: CraReportingCase[] = [
  {
    id: 'CRA-2026-041',
    title: 'Actively Exploited glibc OUTPUT_CHARSET Setuid Escalation in Edge Container Image',
    cveOrRef: 'CVE-2026-136270',
    category: 'EXPLOITED_VULNERABILITY',
    productComponent: 'aegiscore-edge-collector:4.8.2 (Debian 12 base)',
    sbomPurl: 'pkg:deb/debian/libc6@2.36-9+deb12u9?arch=amd64',
    csirtCoordinator: 'ANSSI CERT-FR (France) -> ENISA SRP',
    detectedAtMs: Date.now() - 6 * 3600 * 1000 - 18 * 60 * 1000,
    earlyWarningSubmitted: false,
    notification72hSubmitted: false,
    finalReportSubmitted: false,
    usersNotified: false,
    vexStatus: 'affected',
  },
  {
    id: 'CRA-2026-038',
    title: 'Perimeter Gateway Telemetry Replay Anomaly Affecting Signed Config Updates',
    cveOrRef: 'INC-CRA-8824',
    category: 'SEVERE_INCIDENT',
    productComponent: 'aegiscore-firewall-sync-agent:3.4.1',
    sbomPurl: 'pkg:golang/eu.aegiscore/firewall-sync-agent@3.4.1',
    csirtCoordinator: 'BSI CERT-Bund (Germany) -> ENISA SRP',
    detectedAtMs: Date.now() - 29 * 3600 * 1000,
    earlyWarningSubmitted: true,
    notification72hSubmitted: false,
    finalReportSubmitted: false,
    usersNotified: true,
    vexStatus: 'under_investigation',
  },
  {
    id: 'CRA-2026-031',
    title: 'OpenSSL TLS Session Resumption Memory Leak Patched in PQC Gateway Node',
    cveOrRef: 'CVE-2026-09412',
    category: 'EXPLOITED_VULNERABILITY',
    productComponent: 'aegiscore-pqc-gateway:2.9.4 (FreeBSD 15 pkgbase)',
    sbomPurl: 'pkg:freebsd/openssl@3.5.1?arch=amd64',
    csirtCoordinator: 'NCSC-NL (Netherlands) -> ENISA SRP',
    detectedAtMs: Date.now() - 5 * 86400 * 1000,
    earlyWarningSubmitted: true,
    notification72hSubmitted: true,
    finalReportSubmitted: false,
    usersNotified: true,
    vexStatus: 'fixed',
  },
];

function formatRemaining(msRemaining: number): { label: string; state: 'nominal' | 'warn' | 'overdue' } {
  if (msRemaining <= 0) {
    const overH = Math.floor(Math.abs(msRemaining) / 3600000);
    const overM = Math.floor((Math.abs(msRemaining) % 3600000) / 60000);
    return { label: `OVERDUE +${overH}h ${String(overM).padStart(2, '0')}m`, state: 'overdue' };
  }
  const d = Math.floor(msRemaining / 86400000);
  const h = Math.floor((msRemaining % 86400000) / 3600000);
  const m = Math.floor((msRemaining % 3600000) / 60000);
  const s = Math.floor((msRemaining % 60000) / 1000);
  const label =
    d > 0
      ? `${d}d ${String(h).padStart(2, '0')}h ${String(m).padStart(2, '0')}m`
      : `${String(h).padStart(2, '0')}h ${String(m).padStart(2, '0')}m ${String(s).padStart(2, '0')}s`;
  const state = msRemaining < 6 * 3600 * 1000 ? 'warn' : 'nominal';
  return { label, state };
}

export const EuCraArt14ReportingPipeline: React.FC = () => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';
  const [cases, setCases] = useState<CraReportingCase[]>(INITIAL_CRA_CASES);
  const [selectedCaseId, setSelectedCaseId] = useState<string>(INITIAL_CRA_CASES[0].id);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [exportBanner, setExportBanner] = useState<string | null>(null);

  // Quick-create incident form
  const [newTitle, setNewTitle] = useState('');
  const [newRef, setNewRef] = useState('CVE-2026-');
  const [newCategory, setNewCategory] = useState<CraReportingCase['category']>('EXPLOITED_VULNERABILITY');
  const [newComponent, setNewComponent] = useState('aegiscore-edge-gateway:4.9.0');

  const diagramSvgRef = useRef<SVGSVGElement | null>(null);

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const activeCase = useMemo(
    () => cases.find((c) => c.id === selectedCaseId) ?? cases[0],
    [cases, selectedCaseId]
  );

  // EU CRA Art. 14 statutory deadlines:
  // 24h Early Warning, 72h Notification, 14d Final (for exploited vuln post-patch) or 1 month (30d for severe incident)
  const slaClocks = useMemo(() => {
    const finalHours = activeCase.category === 'EXPLOITED_VULNERABILITY' ? 14 * 24 : 30 * 24;
    const t24 = activeCase.detectedAtMs + 24 * 3600 * 1000 - nowMs;
    const t72 = activeCase.detectedAtMs + 72 * 3600 * 1000 - nowMs;
    const tFinal = activeCase.detectedAtMs + finalHours * 3600 * 1000 - nowMs;
    return {
      early24h: formatRemaining(t24),
      notify72h: formatRemaining(t72),
      finalReport: formatRemaining(tFinal),
      finalWindowLabel:
        activeCase.category === 'EXPLOITED_VULNERABILITY'
          ? '14 Days (Exploited Vulnerability)'
          : '1 Month / 30 Days (Severe Incident)',
    };
  }, [activeCase, nowMs]);

  const toggleGate = (
    field: 'earlyWarningSubmitted' | 'notification72hSubmitted' | 'finalReportSubmitted' | 'usersNotified'
  ) => {
    setCases((prev) =>
      prev.map((c) => (c.id === activeCase.id ? { ...c, [field]: !c[field] } : c))
    );
  };

  const cycleVexStatus = () => {
    setCases((prev) =>
      prev.map((c) => {
        if (c.id !== activeCase.id) return c;
        const next: CraReportingCase['vexStatus'] =
          c.vexStatus === 'affected'
            ? 'under_investigation'
            : c.vexStatus === 'under_investigation'
              ? 'fixed'
              : 'affected';
        return { ...c, vexStatus: next };
      })
    );
  };

  const handleLogNewCase = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    const id = `CRA-2026-${String(Math.floor(100 + Math.random() * 900))}`;
    const created: CraReportingCase = {
      id,
      title: newTitle.trim().slice(0, 140),
      cveOrRef: newRef.trim() || `INC-${id}`,
      category: newCategory,
      productComponent: newComponent.trim() || 'aegiscore-core-service:4.9.0',
      sbomPurl: `pkg:generic/eu.aegiscore/${(newComponent.trim() || 'core').replace(/[^a-z0-9._-]/gi, '-').toLowerCase()}`,
      csirtCoordinator: 'ANSSI CERT-FR (France) -> ENISA SRP',
      detectedAtMs: Date.now(),
      earlyWarningSubmitted: false,
      notification72hSubmitted: false,
      finalReportSubmitted: false,
      usersNotified: false,
      vexStatus: 'under_investigation',
    };
    setCases((prev) => [created, ...prev]);
    setSelectedCaseId(created.id);
    setNewTitle('');
  };

  const downloadJsonArtifact = (kind: 'cyclonedx_sbom' | 'csaf_vex' | 'enisa_srp') => {
    const nowIso = new Date().toISOString();
    let payload: Record<string, unknown>;
    let filename: string;

    if (kind === 'cyclonedx_sbom') {
      filename = `${activeCase.id.toLowerCase()}-cyclonedx-1.6-sbom.json`;
      payload = {
        bomFormat: 'CycloneDX',
        specVersion: '1.6',
        serialNumber: `urn:uuid:aegiscore-${activeCase.id.toLowerCase()}`,
        version: 1,
        metadata: {
          timestamp: nowIso,
          lifecycles: [{ phase: 'operations' }],
          component: {
            type: 'application',
            name: activeCase.productComponent,
            purl: activeCase.sbomPurl,
            supplier: { name: 'AegisCore Sovereign XDR EU' },
          },
        },
        components: [
          {
            type: 'library',
            name: activeCase.productComponent.split(':')[0],
            version: activeCase.productComponent.split(':')[1] || '4.8.2',
            purl: activeCase.sbomPurl,
          },
          {
            type: 'operating-system',
            name: 'OpenBSD 7.8 / FreeBSD 15.0 pkgbase Sovereign Fleet',
            purl: 'pkg:generic/aegiscore/sovereign-bsd-base@2026',
          },
        ],
        vulnerabilities: [
          {
            id: activeCase.cveOrRef,
            source: { name: 'ENISA EU CRA Art. 14 SRP' },
            analysis: {
              state:
                activeCase.vexStatus === 'fixed'
                  ? 'resolved'
                  : activeCase.vexStatus === 'affected'
                    ? 'exploitable'
                    : 'in_triage',
            },
            affects: [{ ref: activeCase.sbomPurl }],
          },
        ],
      };
    } else if (kind === 'csaf_vex') {
      filename = `${activeCase.id.toLowerCase()}-csaf-2.0-vex.json`;
      payload = {
        document: {
          category: 'csaf_vex',
          csaf_version: '2.0',
          title: `EU CRA Art. 14 VEX Advisory — ${activeCase.cveOrRef}`,
          publisher: {
            category: 'vendor',
            name: 'AegisCore Sovereign XDR PSIRT',
            namespace: 'https://aegiscore.eu',
          },
          tracking: {
            id: activeCase.id,
            status: activeCase.finalReportSubmitted ? 'final' : 'interim',
            version: '1',
            initial_release_date: new Date(activeCase.detectedAtMs).toISOString(),
            current_release_date: nowIso,
          },
        },
        product_tree: {
          full_product_names: [
            {
              product_id: 'AEGIS-PROD-01',
              name: activeCase.productComponent,
              product_identification_helper: { purl: activeCase.sbomPurl },
            },
          ],
        },
        vulnerabilities: [
          {
            cve: activeCase.cveOrRef,
            title: activeCase.title,
            product_status:
              activeCase.vexStatus === 'fixed'
                ? { fixed: ['AEGIS-PROD-01'] }
                : activeCase.vexStatus === 'affected'
                  ? { known_affected: ['AEGIS-PROD-01'] }
                  : { under_investigation: ['AEGIS-PROD-01'] },
          },
        ],
      };
    } else {
      filename = `${activeCase.id.toLowerCase()}-enisa-srp-art14-dossier.json`;
      payload = {
        schema: 'EU-CRA-REGULATION-2024-2847-ART14-SRP-V1',
        exportedAtUtc: nowIso,
        regulationTimeline: {
          art14ReportingMandatoryDate: '2026-09-11',
          fullCeMarkingComplianceDate: '2027-12-11',
          maxPenaltyArt64: 'EUR 15,000,000 or 2.5% global annual turnover',
        },
        caseId: activeCase.id,
        eventType: activeCase.category,
        reference: activeCase.cveOrRef,
        summary: activeCase.title,
        productComponent: activeCase.productComponent,
        sbomPurl: activeCase.sbomPurl,
        designatedCsirt: activeCase.csirtCoordinator,
        detectedAtUtc: new Date(activeCase.detectedAtMs).toISOString(),
        slaGates: {
          stage1_24h_early_warning: activeCase.earlyWarningSubmitted ? 'SUBMITTED' : 'PENDING',
          stage2_72h_detailed_notification: activeCase.notification72hSubmitted ? 'SUBMITTED' : 'PENDING',
          stage3_final_report: activeCase.finalReportSubmitted ? 'SUBMITTED' : 'PENDING',
          stage4_affected_users_notified: activeCase.usersNotified ? 'NOTIFIED' : 'PENDING',
        },
      };
    }

    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);

    setExportBanner(`Exported ${filename} ready for ENISA Single Reporting Platform ingestion.`);
    window.setTimeout(() => setExportBanner(null), 4000);
  };

  return (
    <section
      data-testid="eu-cra-art14-pipeline"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-6 font-sans"
    >
      {/* Header & Regulatory Context */}
      <div className="flex flex-col xl:flex-row xl:items-end justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1.5 max-w-4xl">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-amber-400 font-semibold">
              Regulation (EU) 2024/2847 · EU Cyber Resilience Act (CRA) Article 14
            </span>
            <span aria-hidden="true">·</span>
            <span>Art. 14 Reporting Live: Sept 11, 2026</span>
            <span aria-hidden="true">·</span>
            <span>Full CE Marking: Dec 11, 2027</span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-slate-100 flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-amber-400 shrink-0" />
            <span>
              {isFr
                ? 'Pipeline de Notification EU CRA Art. 14 — Plateforme Unique ENISA (24h / 72h / 14j)'
                : 'EU CRA Art. 14 ENISA Single Reporting Platform Pipeline (24h / 72h / 14d)'}
            </span>
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
            {isFr
              ? 'Pilotez les délais légaux de notification des vulnérabilités activement exploitées et incidents graves vers le CSIRT coordinateur et l’ENISA SRP, avec export CycloneDX 1.6 SBOM et CSAF 2.0 VEX en un clic.'
              : 'Track mandatory statutory reporting deadlines for actively exploited vulnerabilities and severe incidents to national CSIRTs and the ENISA Single Reporting Platform, with one-click CycloneDX 1.6 SBOM and CSAF 2.0 VEX exports.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-xs">
          <button
            type="button"
            onClick={() => downloadJsonArtifact('cyclonedx_sbom')}
            className="px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-cyan-700/70 text-cyan-300 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <FileCode2 className="w-3.5 h-3.5" />
            <span>CycloneDX 1.6 SBOM</span>
          </button>
          <button
            type="button"
            onClick={() => downloadJsonArtifact('csaf_vex')}
            className="px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-emerald-700/70 text-emerald-300 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <FileJson className="w-3.5 h-3.5" />
            <span>CSAF 2.0 VEX</span>
          </button>
          <button
            type="button"
            onClick={() => downloadJsonArtifact('enisa_srp')}
            className="px-3.5 py-2 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export ENISA SRP Dossier</span>
          </button>
        </div>
      </div>

      {exportBanner && (
        <div className="rounded-lg bg-emerald-950/60 border border-emerald-700 px-3.5 py-2.5 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{exportBanner}</span>
        </div>
      )}

      {/* Live 24h / 72h / 14d-30d Statutory SLA Countdown Strip */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 font-mono">
        {[
          {
            title: 'Stage 1 · 24h Early Warning',
            subtitle: 'Initial ENISA SRP + National CSIRT alert',
            clock: slaClocks.early24h,
            submitted: activeCase.earlyWarningSubmitted,
            onToggle: () => toggleGate('earlyWarningSubmitted'),
          },
          {
            title: 'Stage 2 · 72h Detailed Notification',
            subtitle: 'Severity, IOCs, SBOM PURL & mitigation',
            clock: slaClocks.notify72h,
            submitted: activeCase.notification72hSubmitted,
            onToggle: () => toggleGate('notification72hSubmitted'),
          },
          {
            title: `Stage 3 · Final Report (${slaClocks.finalWindowLabel})`,
            subtitle: 'Root cause, patch verification & CSAF VEX',
            clock: slaClocks.finalReport,
            submitted: activeCase.finalReportSubmitted,
            onToggle: () => toggleGate('finalReportSubmitted'),
          },
        ].map((stage) => {
          const borderClass = stage.submitted
            ? 'border-emerald-700/70 bg-emerald-950/20'
            : stage.clock.state === 'overdue'
              ? 'border-rose-700/80 bg-rose-950/25'
              : stage.clock.state === 'warn'
                ? 'border-amber-700/80 bg-amber-950/20'
                : 'border-slate-800 bg-slate-950';
          return (
            <div key={stage.title} className={`rounded-xl border p-4 space-y-2.5 ${borderClass}`}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-semibold text-slate-300">{stage.title}</span>
                <Clock className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              </div>
              <div
                className={`text-lg font-bold tabular-nums ${
                  stage.submitted
                    ? 'text-emerald-400'
                    : stage.clock.state === 'overdue'
                      ? 'text-rose-400'
                      : stage.clock.state === 'warn'
                        ? 'text-amber-300'
                        : 'text-cyan-300'
                }`}
              >
                {stage.submitted ? 'SUBMITTED TO ENISA SRP' : stage.clock.label}
              </div>
              <div className="text-[11px] text-slate-400 font-sans">{stage.subtitle}</div>
              <button
                type="button"
                onClick={stage.onToggle}
                className={`w-full py-1.5 px-3 rounded-lg text-[11px] font-semibold inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer ${
                  stage.submitted
                    ? 'bg-emerald-500/20 text-emerald-200 border border-emerald-600/50 hover:bg-emerald-500/30'
                    : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700'
                }`}
              >
                <Send className="w-3 h-3" />
                <span>{stage.submitted ? 'Mark Pending' : 'Mark Stage Submitted'}</span>
              </button>
            </div>
          );
        })}
      </div>

      {/* Exportable SVG + ArchiMate 3.1 Architecture Diagram */}
      <div className="rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
          <span className="font-bold text-slate-200">
            EU CRA Art. 14 Reporting &amp; SBOM/VEX Submission Flow — {activeCase.id} ({activeCase.cveOrRef})
          </span>
          <DiagramExportButtons
            svgRef={diagramSvgRef}
            filenameBase={`aegiscore_eu_cra_art14_${activeCase.id.toLowerCase()}`}
            svgBackground="#020617"
            svgTitle={`EU CRA Art. 14 ENISA SRP Reporting Pipeline — ${activeCase.id}`}
            compact
            testIdPrefix="cra-art14-export"
            getArchimateModel={(): ArchimateModelSpec => ({
              modelId: `eu-cra-art14-${activeCase.id.toLowerCase()}`,
              modelName: `EU CRA Art. 14 ENISA SRP Reporting Pipeline (${activeCase.id})`,
              documentation: `Statutory reporting architecture under EU Cyber Resilience Act (Regulation 2024/2847) Article 14 covering 24h Early Warning, 72h Notification, 14d/1mo Final Report, CycloneDX 1.6 SBOM, and CSAF 2.0 VEX.`,
              viewName: 'EU CRA Art. 14 ENISA Single Reporting Platform Flow',
              nodes: [
                {
                  id: 'cra-psirt-sensor',
                  name: `1. PSIRT & SOC Detection (${activeCase.cveOrRef})`,
                  type: 'ApplicationComponent',
                  documentation: `${activeCase.title} on ${activeCase.productComponent}.`,
                  x: 24,
                  y: 60,
                  w: 205,
                  h: 88,
                  fillRgb: [254, 243, 199],
                  lineRgb: [217, 119, 6],
                  properties: { CaseId: activeCase.id, Reference: activeCase.cveOrRef, PURL: activeCase.sbomPurl },
                },
                {
                  id: 'cra-sbom-vex',
                  name: '2. CycloneDX 1.6 SBOM & CSAF 2.0 VEX Engine',
                  type: 'ApplicationService',
                  documentation: `Generates machine-readable SBOM PURL and VEX status (${activeCase.vexStatus}) signed with Ed25519.`,
                  x: 265,
                  y: 60,
                  w: 215,
                  h: 88,
                  fillRgb: [207, 250, 254],
                  lineRgb: [8, 145, 178],
                  properties: { SBOM: 'CycloneDX 1.6', VEX: 'CSAF 2.0', Status: activeCase.vexStatus },
                },
                {
                  id: 'enisa-srp-gateway',
                  name: '3. ENISA Single Reporting Platform (SRP)',
                  type: 'ApplicationService',
                  documentation: 'Central EU CRA Art. 14 intake enforcing 24h early warning, 72h notification, and 14d/1mo final report.',
                  x: 520,
                  y: 60,
                  w: 215,
                  h: 88,
                  fillRgb: [209, 250, 229],
                  lineRgb: [5, 150, 105],
                  properties: { EarlyWarning: '24h', Notification: '72h', FinalReport: slaClocks.finalWindowLabel },
                },
                {
                  id: 'national-csirt-users',
                  name: `4. ${activeCase.csirtCoordinator} & Affected Users`,
                  type: 'BusinessActor',
                  documentation: 'Coordinated vulnerability disclosure routing to national CSIRTs and affected product users.',
                  x: 775,
                  y: 60,
                  w: 210,
                  h: 88,
                  fillRgb: [237, 233, 254],
                  lineRgb: [124, 58, 237],
                },
              ],
              relationships: [
                { id: 'cra-r1', type: 'Triggering', sourceId: 'cra-psirt-sensor', targetId: 'cra-sbom-vex', name: 'T+0h Triage' },
                { id: 'cra-r2', type: 'Flow', sourceId: 'cra-sbom-vex', targetId: 'enisa-srp-gateway', name: '24h / 72h / 14d JSON' },
                { id: 'cra-r3', type: 'Serving', sourceId: 'enisa-srp-gateway', targetId: 'national-csirt-users', name: 'CSIRT Fan-Out & Advisory' },
              ],
            })}
          />
        </div>

        <svg
          ref={diagramSvgRef}
          viewBox="0 0 880 140"
          className="w-full h-auto"
          role="img"
          aria-label="EU CRA Article 14 ENISA Single Reporting Platform workflow diagram"
        >
          <rect x="2" y="2" width="876" height="136" rx="10" fill="#020617" stroke="#1e293b" strokeWidth="1.2" />
          {/* Connectors */}
          <line x1="205" y1="70" x2="238" y2="70" stroke="#fbbf24" strokeWidth="2" />
          <line x1="426" y1="70" x2="458" y2="70" stroke="#22d3ee" strokeWidth="2" />
          <line x1="654" y1="70" x2="686" y2="70" stroke="#34d399" strokeWidth="2" />

          {/* Box 1 */}
          <rect x="16" y="26" width="189" height="88" rx="8" fill="#1c1917" stroke="#f59e0b" strokeWidth="1.5" />
          <text x="28" y="46" fill="#fbbf24" fontSize="9.5" fontFamily="monospace" fontWeight="bold">1. PSIRT / SOC DETECT</text>
          <text x="28" y="65" fill="#f8fafc" fontSize="11" fontFamily="monospace" fontWeight="bold">{activeCase.cveOrRef}</text>
          <text x="28" y="83" fill="#cbd5e1" fontSize="8.5" fontFamily="monospace">{activeCase.id}</text>
          <text x="28" y="100" fill="#94a3b8" fontSize="8.2" fontFamily="monospace">T+0h Awareness Clock</text>

          {/* Box 2 */}
          <rect x="238" y="26" width="188" height="88" rx="8" fill="#082f49" stroke="#22d3ee" strokeWidth="1.5" />
          <text x="250" y="46" fill="#67e8f9" fontSize="9.5" fontFamily="monospace" fontWeight="bold">2. SBOM + VEX ENGINE</text>
          <text x="250" y="65" fill="#f8fafc" fontSize="10.5" fontFamily="monospace" fontWeight="bold">CycloneDX 1.6 + CSAF</text>
          <text x="250" y="83" fill="#a5f3fc" fontSize="8.5" fontFamily="monospace">VEX: {activeCase.vexStatus.toUpperCase()}</text>
          <text x="250" y="100" fill="#94a3b8" fontSize="8.2" fontFamily="monospace">Signed Ed25519 Digest</text>

          {/* Box 3 */}
          <rect x="458" y="26" width="196" height="88" rx="8" fill="#042f2e" stroke="#10b981" strokeWidth="1.5" />
          <text x="470" y="46" fill="#6ee7b7" fontSize="9.5" fontFamily="monospace" fontWeight="bold">3. ENISA SRP PORTAL</text>
          <text x="470" y="65" fill="#ecfdf5" fontSize="10.5" fontFamily="monospace" fontWeight="bold">24h · 72h · 14d / 1mo</text>
          <text x="470" y="83" fill="#a7f3d0" fontSize="8.5" fontFamily="monospace">
            24h:{activeCase.earlyWarningSubmitted ? 'OK' : 'DUE'} · 72h:{activeCase.notification72hSubmitted ? 'OK' : 'DUE'}
          </text>
          <text x="470" y="100" fill="#94a3b8" fontSize="8.2" fontFamily="monospace">Reg. (EU) 2024/2847 Art.14</text>

          {/* Box 4 */}
          <rect x="686" y="26" width="178" height="88" rx="8" fill="#1e1b4b" stroke="#818cf8" strokeWidth="1.5" />
          <text x="698" y="46" fill="#a5b4fc" fontSize="9.5" fontFamily="monospace" fontWeight="bold">4. CSIRT + CUSTOMERS</text>
          <text x="698" y="65" fill="#f8fafc" fontSize="10" fontFamily="monospace" fontWeight="bold">CERT-FR / BSI / NCSC</text>
          <text x="698" y="83" fill="#c7d2fe" fontSize="8.5" fontFamily="monospace">
            Users: {activeCase.usersNotified ? 'NOTIFIED' : 'PENDING'}
          </text>
          <text x="698" y="100" fill="#94a3b8" fontSize="8.2" fontFamily="monospace">CE Readiness: Dec 2027</text>
        </svg>
      </div>

      {/* Active CRA Art. 14 Cases Table + Quick Log Form */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-mono font-bold text-slate-200">
              Active EU CRA Art. 14 Notification Queue ({cases.length})
            </span>
            <div className="flex items-center gap-2 text-[11px] font-mono">
              <button
                type="button"
                onClick={cycleVexStatus}
                className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 cursor-pointer"
              >
                VEX Status: {activeCase.vexStatus}
              </button>
              <button
                type="button"
                onClick={() => toggleGate('usersNotified')}
                className={`px-2.5 py-1 rounded border cursor-pointer ${
                  activeCase.usersNotified
                    ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                    : 'bg-slate-900 border-slate-700 text-amber-300'
                }`}
              >
                {activeCase.usersNotified ? 'Users Notified' : 'Notify Affected Users'}
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                  <th className="py-2.5 px-4">Case &amp; Reference</th>
                  <th className="py-2.5 px-4">Product / SBOM PURL</th>
                  <th className="py-2.5 px-4">CSIRT Route</th>
                  <th className="py-2.5 px-4 text-right">Gates (24h / 72h / Final)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {cases.map((item) => {
                  const selected = item.id === activeCase.id;
                  return (
                    <tr
                      key={item.id}
                      onClick={() => setSelectedCaseId(item.id)}
                      className={`cursor-pointer transition-colors ${
                        selected ? 'bg-cyan-950/35' : 'hover:bg-slate-900/80'
                      }`}
                    >
                      <td className="py-3 px-4">
                        <div className="font-mono font-bold text-slate-100">
                          {item.id} · <span className="text-amber-300">{item.cveOrRef}</span>
                        </div>
                        <div className="text-[11px] text-slate-400 line-clamp-1 mt-0.5">{item.title}</div>
                      </td>
                      <td className="py-3 px-4 font-mono">
                        <div className="text-slate-200">{item.productComponent}</div>
                        <div className="text-[10px] text-slate-500 truncate max-w-[230px]">{item.sbomPurl}</div>
                      </td>
                      <td className="py-3 px-4 text-[11px] text-slate-300 whitespace-nowrap">
                        {item.csirtCoordinator}
                      </td>
                      <td className="py-3 px-4 text-right font-mono text-[11px] whitespace-nowrap tabular-nums">
                        <span className={item.earlyWarningSubmitted ? 'text-emerald-400' : 'text-rose-400'}>
                          24h:{item.earlyWarningSubmitted ? 'OK' : 'DUE'}
                        </span>
                        <span className="text-slate-600 mx-1">/</span>
                        <span className={item.notification72hSubmitted ? 'text-emerald-400' : 'text-amber-300'}>
                          72h:{item.notification72hSubmitted ? 'OK' : 'OPEN'}
                        </span>
                        <span className="text-slate-600 mx-1">/</span>
                        <span className={item.finalReportSubmitted ? 'text-emerald-400' : 'text-slate-400'}>
                          FIN:{item.finalReportSubmitted ? 'OK' : 'OPEN'}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Log New CRA Art. 14 Case */}
        <form
          onSubmit={handleLogNewCase}
          className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3 text-xs"
        >
          <div className="font-bold text-slate-100 flex items-center gap-1.5">
            <Plus className="w-4 h-4 text-cyan-400" />
            <span>Start New Art. 14 Reporting Clock</span>
          </div>

          <label className="block space-y-1">
            <span className="text-slate-400">Vulnerability / Incident Summary</span>
            <input
              type="text"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="e.g. Zero-day RCE in edge TLS parser"
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </label>

          <div className="grid grid-cols-2 gap-2.5">
            <label className="block space-y-1">
              <span className="text-slate-400">CVE / Incident ID</span>
              <input
                type="text"
                value={newRef}
                onChange={(e) => setNewRef(e.target.value)}
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-slate-400">Art. 14 Category</span>
              <select
                value={newCategory}
                onChange={(e) => setNewCategory(e.target.value as CraReportingCase['category'])}
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2 py-2 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="EXPLOITED_VULNERABILITY">Exploited Vuln (14d)</option>
                <option value="SEVERE_INCIDENT">Severe Incident (30d)</option>
              </select>
            </label>
          </div>

          <label className="block space-y-1">
            <span className="text-slate-400">Affected Product &amp; Version</span>
            <input
              type="text"
              value={newComponent}
              onChange={(e) => setNewComponent(e.target.value)}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </label>

          <button
            type="submit"
            disabled={!newTitle.trim()}
            className="w-full py-2 px-4 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-50 text-slate-950 font-bold transition-colors cursor-pointer inline-flex items-center justify-center gap-1.5"
          >
            <ShieldCheck className="w-4 h-4" />
            <span>Trigger 24h / 72h CRA SLA Timer</span>
          </button>

          <div className="pt-2 border-t border-slate-800 text-[11px] text-slate-400 flex items-start gap-2">
            <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
            <span>
              Non-compliance with CRA Art. 14 reporting or essential cybersecurity requirements carries administrative fines up to EUR 15M or 2.5% global turnover.
            </span>
          </div>
        </form>
      </div>
    </section>
  );
};
