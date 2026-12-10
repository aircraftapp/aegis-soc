import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  FileSpreadsheet,
  FileText,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import {
  ComplianceControlStatus,
  INITIAL_MULTI_FRAMEWORK_CONTROLS,
  MultiFrameworkControlItem,
  REGULATORY_FRAMEWORK_CATALOG,
  RegulatoryFrameworkId,
} from '../data/multiFrameworkComplianceData';

interface MultiFrameworkCompliancePanelProps {
  onlineFirewalls?: number;
  totalFirewalls?: number;
  pqcRotationsCount?: number;
  onStatusNotice?: (message: string) => void;
  onControlsChange?: (controls: MultiFrameworkControlItem[]) => void;
}

function escapeCsvCell(value: string | number | null | undefined): string {
  const raw = value == null ? '' : String(value);
  const sanitized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\n\r]/.test(sanitized)) {
    return `"${sanitized.replace(/"/g, '""')}"`;
  }
  return sanitized;
}

export const MultiFrameworkCompliancePanel: React.FC<MultiFrameworkCompliancePanelProps> = ({
  onlineFirewalls = 6,
  totalFirewalls = 6,
  pqcRotationsCount = 0,
  onStatusNotice,
  onControlsChange,
}) => {
  const [controls, setControls] = useState<MultiFrameworkControlItem[]>(
    INITIAL_MULTI_FRAMEWORK_CONTROLS
  );
  const [selectedFramework, setSelectedFramework] = useState<'ALL' | RegulatoryFrameworkId>('ALL');
  const [statusFilter, setStatusFilter] = useState<'ALL' | ComplianceControlStatus>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [localNotice, setLocalNotice] = useState<string | null>(null);

  const emitNotice = (msg: string) => {
    setLocalNotice(msg);
    onStatusNotice?.(msg);
  };

  const frameworkStats = useMemo(() => {
    return REGULATORY_FRAMEWORK_CATALOG.map((fw) => {
      const items = controls.filter((c) => c.framework === fw.id);
      const compliant = items.filter((c) => c.status === 'COMPLIANT').length;
      const inProgress = items.filter((c) => c.status === 'IN_PROGRESS').length;
      const gap = items.filter((c) => c.status === 'GAP').length;
      const scorePct =
        items.length > 0
          ? Number((((compliant + inProgress * 0.65) / items.length) * 100).toFixed(1))
          : 100;
      const postureLabel =
        gap > 0 ? 'REMEDIATION' : inProgress > 0 ? 'IN REVIEW' : 'CERTIFIED';
      return {
        ...fw,
        total: items.length,
        compliant,
        inProgress,
        gap,
        scorePct,
        postureLabel,
      };
    });
  }, [controls]);

  const compositeSummary = useMemo(() => {
    const total = controls.length;
    const compliant = controls.filter((c) => c.status === 'COMPLIANT').length;
    const inProgress = controls.filter((c) => c.status === 'IN_PROGRESS').length;
    const avgScore =
      frameworkStats.reduce((acc, s) => acc + s.scorePct, 0) /
      Math.max(1, frameworkStats.length);
    return {
      total,
      compliant,
      inProgress,
      avgScore: Number(avgScore.toFixed(1)),
    };
  }, [controls, frameworkStats]);

  const filteredControls = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return controls.filter((item) => {
      if (selectedFramework !== 'ALL' && item.framework !== selectedFramework) return false;
      if (statusFilter !== 'ALL' && item.status !== statusFilter) return false;
      if (!q) return true;
      return (
        item.id.toLowerCase().includes(q) ||
        item.framework.toLowerCase().includes(q) ||
        item.clauseRef.toLowerCase().includes(q) ||
        item.title.toLowerCase().includes(q) ||
        item.requirement.toLowerCase().includes(q) ||
        item.operationalEvidence.toLowerCase().includes(q) ||
        item.crossMapping.toLowerCase().includes(q) ||
        item.owner.toLowerCase().includes(q)
      );
    });
  }, [controls, selectedFramework, statusFilter, searchQuery]);

  const handleToggleControlStatus = (controlId: string) => {
    const nowUtc = new Date().toISOString();
    let updatedItemTitle = '';
    let nextStateLabel: ComplianceControlStatus = 'COMPLIANT';

    setControls((prev) => {
      const next = prev.map((item) => {
        if (item.id !== controlId) return item;
        const nextStatus: ComplianceControlStatus =
          item.status === 'COMPLIANT' ? 'IN_PROGRESS' : 'COMPLIANT';
        updatedItemTitle = `${item.id} (${item.clauseRef})`;
        nextStateLabel = nextStatus;
        return {
          ...item,
          status: nextStatus,
          lastVerifiedUtc: nowUtc,
        };
      });
      onControlsChange?.(next);
      return next;
    });

    if (updatedItemTitle) {
      emitNotice(
        `Updated ${updatedItemTitle} to ${nextStateLabel === 'COMPLIANT' ? 'COMPLIANT' : 'IN PROGRESS'} at ${nowUtc.slice(11, 19)} UTC.`
      );
    }
  };

  const handleExportCsv = () => {
    const generatedAt = new Date().toISOString();
    const lines: string[] = [];

    lines.push(['SECTION', 'FRAMEWORK', 'STANDARD', 'SCORE_PCT', 'COMPLIANT', 'TOTAL', 'POSTURE'].map(escapeCsvCell).join(','));
    frameworkStats.forEach((fw) => {
      lines.push(
        [
          'FRAMEWORK_SUMMARY',
          fw.shortName,
          fw.referenceStandard,
          `${fw.scorePct.toFixed(1)}%`,
          fw.compliant,
          fw.total,
          fw.postureLabel,
        ]
          .map(escapeCsvCell)
          .join(',')
      );
    });
    lines.push('');

    lines.push(
      [
        'CONTROL_ID',
        'FRAMEWORK',
        'CLAUSE_OR_WORKSHOP',
        'CONTROL_TITLE',
        'REQUIREMENT',
        'OPERATIONAL_EVIDENCE',
        'CROSS_FRAMEWORK_MAPPING',
        'OWNER',
        'STATUS',
        'LAST_VERIFIED_UTC',
      ]
        .map(escapeCsvCell)
        .join(',')
    );

    filteredControls.forEach((c) => {
      lines.push(
        [
          c.id,
          c.framework,
          c.clauseRef,
          c.title,
          c.requirement,
          c.operationalEvidence,
          c.crossMapping,
          c.owner,
          c.status,
          c.lastVerifiedUtc,
        ]
          .map(escapeCsvCell)
          .join(',')
      );
    });

    const csv = `\uFEFF${lines.join('\r\n')}`;
    const fileName = `AegisCore-ISO27001-EBIOS-ISO27005-HDS-HIPAA-LPM-${generatedAt.slice(0, 10)}.csv`;
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    a.click();
    URL.revokeObjectURL(url);

    emitNotice(
      `Exported ${fileName} (${filteredControls.length} controls across ISO 27001, EBIOS-RM, ISO 27005, HDS, HIPAA & LPM).`
    );
  };

  const handleExportPdf = () => {
    const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
    const generatedUtc = new Date().toISOString().replace('T', ' ').slice(0, 19);

    doc.setFontSize(14);
    doc.setTextColor(15, 23, 42);
    doc.text('AegisCore XDR — Multi-Framework Regulatory Compliance Report', 40, 44);

    doc.setFontSize(9);
    doc.setTextColor(71, 85, 105);
    doc.text(
      `Frameworks: ISO/IEC 27001:2022 · EBIOS-RM · ISO/IEC 27005:2022 · HDS v2.0 · HIPAA (45 CFR §164) · LPM (OIV)`,
      40,
      62
    );
    doc.text(
      `Composite Maturity: ${compositeSummary.avgScore.toFixed(1)}% (${compositeSummary.compliant}/${compositeSummary.total} Compliant)  |  Firewalls: ${onlineFirewalls}/${totalFirewalls}  |  PQC Rotations: ${pqcRotationsCount}  |  Generated: ${generatedUtc} UTC`,
      40,
      76
    );

    autoTable(doc, {
      startY: 94,
      head: [['Framework', 'Reference Standard', 'Authority', 'Compliant', 'Maturity', 'Posture']],
      body: frameworkStats.map((fw) => [
        fw.shortName,
        fw.referenceStandard,
        fw.authority,
        `${fw.compliant}/${fw.total}`,
        `${fw.scorePct.toFixed(1)}%`,
        fw.postureLabel,
      ]),
      theme: 'grid',
      styles: { fontSize: 8, cellPadding: 4.5 },
      headStyles: { fillColor: [15, 23, 42], textColor: [226, 232, 240] },
    });

    const afterSummaryY =
      (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY || 250;
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text(
      `Control & Clause Mapping Register (${selectedFramework === 'ALL' ? 'All 6 Frameworks' : selectedFramework})`,
      40,
      afterSummaryY + 22
    );

    autoTable(doc, {
      startY: afterSummaryY + 32,
      head: [['Control ID', 'Framework & Clause', 'Requirement & Operational Evidence', 'Cross-Mapping', 'Status']],
      body: filteredControls.map((c) => [
        c.id,
        `${c.framework}\n${c.clauseRef}`,
        `${c.title}\n${c.operationalEvidence}`,
        c.crossMapping,
        c.status,
      ]),
      theme: 'grid',
      styles: { fontSize: 7.2, cellPadding: 4, overflow: 'linebreak' },
      headStyles: { fillColor: [15, 23, 42], textColor: [226, 232, 240] },
      columnStyles: {
        0: { cellWidth: 66 },
        1: { cellWidth: 92 },
        2: { cellWidth: 196 },
        3: { cellWidth: 108 },
        4: { cellWidth: 53 },
      },
    });

    const pageCount = doc.getNumberOfPages();
    for (let i = 1; i <= pageCount; i++) {
      doc.setPage(i);
      doc.setFontSize(7.5);
      doc.setTextColor(100, 116, 139);
      doc.text(
        `AegisCore XDR · ISO 27001 · EBIOS-RM · ISO 27005 · HDS · HIPAA · LPM Compliance Report · Page ${i} of ${pageCount}`,
        40,
        822
      );
    }

    const fileName = `AegisCore-ISO27001-EBIOS-ISO27005-HDS-HIPAA-LPM-${new Date().toISOString().slice(0, 10)}.pdf`;
    doc.save(fileName);
    emitNotice(
      `Exported ${fileName} (${filteredControls.length} controls across 6 frameworks, ${pageCount} pages).`
    );
  };

  return (
    <section
      aria-label="Unified Regulatory Compliance Frameworks: ISO 27001, EBIOS-RM, ISO 27005, HDS, HIPAA, and LPM"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-emerald-400 font-semibold">
              6 Active Regulatory &amp; Risk Frameworks
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-slate-200">
              Composite Maturity {compositeSummary.avgScore.toFixed(1)}%
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              {compositeSummary.compliant}/{compositeSummary.total} Controls Verified
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              Fleet {onlineFirewalls}/{totalFirewalls} Online
            </span>
          </div>

          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
            <span>
              Unified Compliance Matrix — ISO 27001 · EBIOS-RM · ISO 27005 · HDS · HIPAA · LPM
            </span>
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs shrink-0">
          <button
            type="button"
            onClick={handleExportCsv}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-emerald-700/60 text-emerald-200 font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400" />
            <span>Export 6-Framework CSV</span>
          </button>

          <button
            type="button"
            onClick={handleExportPdf}
            className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5" />
            <span>Export 6-Framework PDF</span>
          </button>
        </div>
      </div>

      {/* 6-Framework Executive Scorecard Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3 font-mono">
        {frameworkStats.map((fw) => {
          const isSelected = selectedFramework === fw.id;
          return (
            <button
              key={fw.id}
              type="button"
              onClick={() =>
                setSelectedFramework((prev) => (prev === fw.id ? 'ALL' : fw.id))
              }
              className={`text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                isSelected
                  ? 'bg-emerald-950/40 border-emerald-500/80'
                  : 'bg-slate-950 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-1.5">
                <span className="text-xs font-bold text-slate-100 whitespace-nowrap">
                  {fw.shortName}
                </span>
                <span
                  className={`text-[10px] font-bold whitespace-nowrap ${
                    fw.postureLabel === 'CERTIFIED'
                      ? 'text-emerald-400'
                      : fw.postureLabel === 'IN REVIEW'
                        ? 'text-amber-300'
                        : 'text-rose-400'
                  }`}
                >
                  {fw.postureLabel}
                </span>
              </div>

              <div className="text-xl font-bold text-emerald-300 tabular-nums mt-1.5">
                {fw.scorePct.toFixed(1)}%
              </div>

              <div className="mt-1.5 h-1 w-full rounded-full bg-slate-800 overflow-hidden">
                <div
                  className={`h-full w-full rounded-full origin-left ${
                    fw.postureLabel === 'CERTIFIED' ? 'bg-emerald-400' : 'bg-amber-400'
                  }`}
                  style={{ transform: `scaleX(${Math.max(0, Math.min(1, fw.scorePct / 100))})` }}
                />
              </div>

              <div className="text-[10.5px] text-slate-400 mt-1.5 tabular-nums">
                {fw.compliant}/{fw.total} Verified · {fw.authority}
              </div>
              <div className="text-[10px] text-slate-500 font-sans truncate mt-0.5" title={fw.referenceStandard}>
                {fw.referenceStandard}
              </div>
            </button>
          );
        })}
      </div>

      {/* Filter Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div
          role="group"
          aria-label="Filter compliance controls by regulatory framework"
          className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px]"
        >
          <button
            type="button"
            onClick={() => setSelectedFramework('ALL')}
            className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              selectedFramework === 'ALL'
                ? 'bg-slate-800 text-emerald-300 font-bold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            All 6 ({controls.length})
          </button>
          {REGULATORY_FRAMEWORK_CATALOG.map((fw) => (
            <button
              key={fw.id}
              type="button"
              onClick={() => setSelectedFramework(fw.id)}
              className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                selectedFramework === fw.id
                  ? 'bg-slate-800 text-emerald-300 font-bold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {fw.shortName}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search clause, ePHI, PDIS, EBIOS..."
              aria-label="Search multi-framework compliance controls"
              className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 placeholder:text-slate-500 text-xs focus:outline-none focus:border-emerald-500/70 w-56 sm:w-64"
            />
          </div>

          <div className="inline-flex p-0.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px]">
            {(
              [
                { id: 'ALL', label: 'All Status' },
                { id: 'COMPLIANT', label: 'Compliant' },
                { id: 'IN_PROGRESS', label: 'In Progress' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setStatusFilter(opt.id)}
                className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  statusFilter === opt.id
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {localNotice && (
        <div className="px-3.5 py-2 rounded-lg bg-emerald-950/40 border border-emerald-800/70 text-emerald-200 text-xs font-mono flex items-center justify-between gap-2">
          <span className="flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>{localNotice}</span>
          </span>
          <button
            type="button"
            onClick={() => setLocalNotice(null)}
            className="text-[11px] text-emerald-400 hover:text-emerald-200 cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Control Mapping & Evidence Table */}
      <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/50">
        {filteredControls.length === 0 ? (
          <div className="p-6 text-center space-y-2">
            <div className="text-xs font-semibold text-slate-200">
              No controls match the active filter criteria
            </div>
            <button
              type="button"
              onClick={() => {
                setSelectedFramework('ALL');
                setStatusFilter('ALL');
                setSearchQuery('');
              }}
              className="px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs font-mono text-cyan-300 cursor-pointer"
            >
              Reset Filters
            </button>
          </div>
        ) : (
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/90 font-mono text-[10.5px] uppercase text-slate-400">
                <th className="py-2.5 px-3 font-semibold">Framework &amp; Clause</th>
                <th className="py-2.5 px-3 font-semibold">Control &amp; Live Evidence</th>
                <th className="py-2.5 px-3 font-semibold">Cross-Framework Mapping</th>
                <th className="py-2.5 px-3 font-semibold">Owner</th>
                <th className="py-2.5 px-3 font-semibold">Status</th>
                <th className="py-2.5 px-3 font-semibold text-right">Audit Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredControls.map((ctrl) => (
                <tr key={ctrl.id} className="hover:bg-slate-900/60 transition-colors">
                  <td className="py-3 px-3 align-top font-mono whitespace-nowrap">
                    <div className="font-bold text-slate-100">
                      {REGULATORY_FRAMEWORK_CATALOG.find((f) => f.id === ctrl.framework)?.shortName}
                    </div>
                    <div className="text-[10.5px] text-cyan-300 mt-0.5">{ctrl.id}</div>
                    <div className="text-[10.5px] text-slate-400 mt-0.5 max-w-[180px] whitespace-normal">
                      {ctrl.clauseRef}
                    </div>
                  </td>

                  <td className="py-3 px-3 align-top max-w-md">
                    <div className="font-semibold text-slate-100">{ctrl.title}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">
                      {ctrl.requirement}
                    </div>
                    <div className="text-[11px] font-mono text-emerald-300/90 mt-1">
                      Evidence: {ctrl.operationalEvidence}
                    </div>
                  </td>

                  <td className="py-3 px-3 align-top font-mono text-[11px] text-slate-300 max-w-xs">
                    {ctrl.crossMapping}
                  </td>

                  <td className="py-3 px-3 align-top font-mono text-[11px] text-slate-300 whitespace-nowrap">
                    <div>{ctrl.owner}</div>
                    <div className="text-[10px] text-slate-500 tabular-nums mt-0.5">
                      {ctrl.lastVerifiedUtc.replace('T', ' ').slice(0, 16)}Z
                    </div>
                  </td>

                  <td className="py-3 px-3 align-top font-mono whitespace-nowrap">
                    {ctrl.status === 'COMPLIANT' ? (
                      <span className="inline-flex items-center gap-1 text-emerald-400 font-bold">
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                        <span>COMPLIANT</span>
                      </span>
                    ) : ctrl.status === 'IN_PROGRESS' ? (
                      <span className="inline-flex items-center gap-1 text-amber-300 font-bold">
                        <Clock className="w-3.5 h-3.5 shrink-0" />
                        <span>IN PROGRESS</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-rose-400 font-bold">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                        <span>GAP</span>
                      </span>
                    )}
                  </td>

                  <td className="py-3 px-3 align-top text-right whitespace-nowrap font-mono">
                    <button
                      type="button"
                      onClick={() => handleToggleControlStatus(ctrl.id)}
                      className={`px-2.5 py-1 rounded text-[11px] font-semibold transition-colors cursor-pointer ${
                        ctrl.status === 'COMPLIANT'
                          ? 'bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300'
                          : 'bg-emerald-500 hover:bg-emerald-400 text-slate-950'
                      }`}
                    >
                      {ctrl.status === 'COMPLIANT' ? 'Re-Audit' : 'Mark Verified'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
};
