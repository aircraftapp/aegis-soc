import React, { useEffect, useMemo, useState } from 'react';
import {
  Award,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Download,
  FileCheck2,
  FileText,
  Lock,
  Plus,
  Scale,
  Search,
  ShieldCheck,
} from 'lucide-react';
import {
  buildUsptoProvisionalSpecMarkdown,
  INITIAL_TRADE_SECRET_PARTITION,
  INITIAL_USPTO_IDS_CITATIONS,
  INITIAL_USPTO_PATENT_DOCKETS,
  INITIAL_USPTO_TRADEMARKS,
  TradeSecretPartitionItem,
  UsptoClaimItem,
  UsptoEntityStatus,
  UsptoFilingType,
  UsptoIdsCitation,
  UsptoPatentDocket,
  UsptoProsecutionStage,
  UsptoTrademarkRecord,
} from '../data/usptoIpData';
import { UsptoClaimArchitectPanel } from './uspto/UsptoClaimArchitectPanel';
import { UsptoIdsAndFtoPanel } from './uspto/UsptoIdsAndFtoPanel';
import { UsptoFeesAdsTrademarksPanel } from './uspto/UsptoFeesAdsTrademarksPanel';
import { UsptoDocumentationSuitePanel } from './uspto/UsptoDocumentationSuitePanel';
import type {
  ComplianceAuditActionType,
  ComplianceAuditActorType,
} from '../data/complianceAuditLogData';

type UsptoSubTab =
  | 'dockets'
  | 'filing_docs'
  | 'claims'
  | 'ids_prior_art'
  | 'fees_trademarks'
  | 'trade_secrets';

interface UsptoIpOfficeCommandViewProps {
  onLogComplianceAudit?: (entry: {
    actionType: ComplianceAuditActionType;
    actorType: ComplianceAuditActorType;
    actorId: string;
    actorName: string;
    targetAsset: string;
    summary: string;
    complianceRef: string;
    outcome?: 'ENFORCED' | 'REVERTED' | 'VERIFIED';
  }) => void;
}

const STORAGE_KEYS = {
  dockets: 'aegiscore.uspto.v1.dockets',
  ids: 'aegiscore.uspto.v1.ids_citations',
  trademarks: 'aegiscore.uspto.v1.trademarks',
  tradeSecrets: 'aegiscore.uspto.v1.trade_secrets',
};

const STAGE_ORDER: UsptoProsecutionStage[] = [
  'DISCLOSURE_CAPTURED',
  'PROVISIONAL_FILED',
  'NON_PROVISIONAL_FILED',
  'NON_FINAL_OA',
  'FINAL_OA_OR_RCE',
  'NOTICE_OF_ALLOWANCE',
  'ISSUED_PATENT',
];

const STAGE_LABELS: Record<UsptoProsecutionStage, string> = {
  DISCLOSURE_CAPTURED: 'Invention Disclosure',
  PROVISIONAL_FILED: 'Provisional Filed (§ 111(b))',
  NON_PROVISIONAL_FILED: 'Non-Provisional (§ 111(a))',
  NON_FINAL_OA: 'Non-Final Office Action',
  FINAL_OA_OR_RCE: 'Final OA / RCE',
  NOTICE_OF_ALLOWANCE: 'Notice of Allowance',
  ISSUED_PATENT: 'Issued U.S. Patent',
};

async function computeSha256Hex(payload: string): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const bytes = new TextEncoder().encode(payload);
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return 'sha256-unavailable-in-non-browser-context';
}

function triggerDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function loadStored<T>(key: string, fallback: T): T {
  if (typeof window === 'undefined') return fallback;
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export const UsptoIpOfficeCommandView: React.FC<UsptoIpOfficeCommandViewProps> = ({
  onLogComplianceAudit,
}) => {
  const [activeSubTab, setActiveSubTab] = useState<UsptoSubTab>('dockets');

  const [dockets, setDockets] = useState<UsptoPatentDocket[]>(() =>
    loadStored(STORAGE_KEYS.dockets, INITIAL_USPTO_PATENT_DOCKETS)
  );
  const [idsCitations, setIdsCitations] = useState<UsptoIdsCitation[]>(() =>
    loadStored(STORAGE_KEYS.ids, INITIAL_USPTO_IDS_CITATIONS)
  );
  const [trademarks, setTrademarks] = useState<UsptoTrademarkRecord[]>(() =>
    loadStored(STORAGE_KEYS.trademarks, INITIAL_USPTO_TRADEMARKS)
  );
  const [tradeSecrets, setTradeSecrets] = useState<TradeSecretPartitionItem[]>(() =>
    loadStored(STORAGE_KEYS.tradeSecrets, INITIAL_TRADE_SECRET_PARTITION)
  );

  // Dockets view filters & state
  const [searchQuery, setSearchQuery] = useState('');
  const [stageFilter, setStageFilter] = useState<'ALL' | UsptoProsecutionStage>('ALL');
  const [expandedDocketId, setExpandedDocketId] = useState<string | null>(
    INITIAL_USPTO_PATENT_DOCKETS[0]?.docketId ?? null
  );
  const [selectedClaimDocketId, setSelectedClaimDocketId] = useState<string>(
    INITIAL_USPTO_PATENT_DOCKETS[0]?.docketId ?? 'AEGIS-PAT-2026-001'
  );
  const [showNewDisclosure, setShowNewDisclosure] = useState(false);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  // New Invention Disclosure form state
  const [newTitle, setNewTitle] = useState('');
  const [newScope, setNewScope] = useState('');
  const [newFilingType, setNewFilingType] = useState<UsptoFilingType>('PROVISIONAL_111B');
  const [newEntityStatus, setNewEntityStatus] = useState<UsptoEntityStatus>('SMALL');
  const [newCpc, setNewCpc] = useState('H04L 63/0227, H04L 9/0869');
  const [newInventors, setNewInventors] = useState('U. Moorjani (Principal Systems Architect)');
  const [newTechImprovement, setNewTechImprovement] = useState('');
  const [newIndependentClaim, setNewIndependentClaim] = useState('');
  const [newTrackOne, setNewTrackOne] = useState(false);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.dockets, JSON.stringify(dockets));
    } catch {
      // Ignore storage quota issues
    }
  }, [dockets]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.ids, JSON.stringify(idsCitations));
    } catch {
      // Ignore storage quota issues
    }
  }, [idsCitations]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.trademarks, JSON.stringify(trademarks));
    } catch {
      // Ignore storage quota issues
    }
  }, [trademarks]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.tradeSecrets, JSON.stringify(tradeSecrets));
    } catch {
      // Ignore storage quota issues
    }
  }, [tradeSecrets]);

  const notify = (msg: string) => {
    setStatusBanner(msg);
  };

  const emitAudit = (summary: string, details: string, tags: string[]) => {
    onLogComplianceAudit?.({
      actionType: 'PLAYBOOK_EXECUTION',
      actorType: 'SOC_ENGINEER',
      actorId: 'USPTO-IP-COUNSEL-01',
      actorName: 'IP Counsel & Principal Architect',
      targetAsset: 'USPTO Patent Center Vault',
      summary: `${summary} — ${details}`,
      complianceRef: tags.join(' · '),
      outcome: 'VERIFIED',
    });
  };

  const filteredDockets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return dockets.filter((d) => {
      if (stageFilter !== 'ALL' && d.stage !== stageFilter) return false;
      if (!q) return true;
      return `${d.docketId} ${d.title} ${d.applicationNumber} ${d.cpcClasses.join(' ')} ${d.artUnit} ${d.inventors.join(' ')}`
        .toLowerCase()
        .includes(q);
    });
  }, [dockets, searchQuery, stageFilter]);

  const kpiMetrics = useMemo(() => {
    const totalDockets = dockets.length;
    const allowedOrIssued = dockets.filter(
      (d) => d.stage === 'NOTICE_OF_ALLOWANCE' || d.stage === 'ISSUED_PATENT'
    ).length;
    const trackOneCount = dockets.filter((d) => d.trackOnePrioritized).length;
    const pendingIds = idsCitations.filter((c) => !c.submittedOnSb08a).length;
    const activeTrademarks = trademarks.length;
    const dtsaSecrets = tradeSecrets.filter(
      (t) => t.recommendedProtection !== 'USPTO_UTILITY_PATENT'
    ).length;
    return {
      totalDockets,
      allowedOrIssued,
      trackOneCount,
      pendingIds,
      activeTrademarks,
      dtsaSecrets,
    };
  }, [dockets, idsCitations, trademarks, tradeSecrets]);

  const handleCreateDisclosure = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    const seq = String(dockets.length + 1).padStart(3, '0');
    const docketId = `AEGIS-PAT-2026-${seq}`;
    const today = new Date().toISOString().slice(0, 10);
    const nextYear = `${Number(today.slice(0, 4)) + 1}${today.slice(4)}`;
    const appNum =
      newFilingType === 'PROVISIONAL_111B'
        ? `63/${860 + dockets.length},${100 + dockets.length * 13}`
        : `19/${310 + dockets.length},${200 + dockets.length * 19}`;

    const created: UsptoPatentDocket = {
      docketId,
      title: newTitle.trim(),
      shortScope:
        newScope.trim() ||
        'Sovereign multi-OS cybersecurity and cryptographic policy enforcement invention.',
      applicationNumber: appNum,
      confirmationNumber: String(4000 + dockets.length * 137),
      filingType: newFilingType,
      stage: newFilingType === 'PROVISIONAL_111B' ? 'DISCLOSURE_CAPTURED' : 'NON_PROVISIONAL_FILED',
      jurisdiction:
        newFilingType === 'PROVISIONAL_111B'
          ? 'US Provisional (35 U.S.C. § 111(b))'
          : 'US Utility (35 U.S.C. § 111(a) · § 287(a))',
      filingDateUtc: today,
      provisionalConversionDeadlineUtc:
        newFilingType === 'PROVISIONAL_111B' ? nextYear : undefined,
      nextStatutoryActionDateUtc: nextYear,
      nextStatutoryActionLabel:
        newFilingType === 'PROVISIONAL_111B'
          ? '12-Month Non-Provisional Conversion Deadline (35 U.S.C. § 119(e))'
          : 'Awaiting USPTO First Office Action',
      cpcClasses: newCpc
        .split(',')
        .map((c) => c.trim())
        .filter(Boolean),
      techCenter: 'TC 2400 (Networking & Computer Security)',
      artUnit: '2491',
      examinerStatus: 'Captured in USPTO IP Command Center · Ready for Patent Center E-Filing',
      entityStatus: newEntityStatus,
      inventors: newInventors
        .split(';')
        .map((s) => s.trim())
        .filter(Boolean),
      assignee: 'AegisCore Systems Inc.',
      trackOnePrioritized: newTrackOne,
      nonPublicationRequest: false,
      mappedAegisModules: ['UsptoIpOfficeCommandView.tsx'],
      abstractText:
        newScope.trim() ||
        `A hardware-assisted cybersecurity architecture implementing ${newTitle.trim()} with deterministic kernel policy enforcement and cryptographic auditability.`,
      technicalImprovement101:
        newTechImprovement.trim() ||
        'Improves network packet inspection throughput and cryptographic isolation in kernel space while preventing unauthorized lateral movement.',
      claims: [
        {
          claimNumber: 1,
          type: 'INDEPENDENT_SYSTEM',
          text:
            newIndependentClaim.trim() ||
            `A cybersecurity control-plane system comprising: a hardware processor and memory storing instructions that cause the processor to execute ${newTitle.trim().toLowerCase()} across kernel packet-filtering firewalls; verify cryptographic SHA-256 digests prior to commit; and emit tamper-evident audit records to a compliance vault.`,
        },
      ],
    };

    setDockets((prev) => [created, ...prev]);
    setExpandedDocketId(created.docketId);
    setSelectedClaimDocketId(created.docketId);
    setNewTitle('');
    setNewScope('');
    setNewTechImprovement('');
    setNewIndependentClaim('');
    setShowNewDisclosure(false);
    notify(`Created USPTO docket ${created.docketId} (${created.applicationNumber}).`);
    emitAudit(
      `Captured USPTO Invention Disclosure ${created.docketId}`,
      `${created.title} (${created.filingType}) assigned to ${created.assignee}.`,
      ['USPTO', '35-USC-111', 'IP-DISCLOSURE']
    );
  };

  const handleAdvanceStage = (docketId: string) => {
    setDockets((prev) =>
      prev.map((d) => {
        if (d.docketId !== docketId) return d;
        const idx = STAGE_ORDER.indexOf(d.stage);
        const nextStage = STAGE_ORDER[Math.min(STAGE_ORDER.length - 1, idx + 1)];
        return {
          ...d,
          stage: nextStage,
          examinerStatus: `Stage updated to ${STAGE_LABELS[nextStage]}`,
        };
      })
    );
    notify(`Advanced prosecution stage for ${docketId}.`);
  };

  const handleUpdateClaimText = (docketId: string, claimNumber: number, nextText: string) => {
    setDockets((prev) =>
      prev.map((d) =>
        d.docketId !== docketId
          ? d
          : {
              ...d,
              claims: d.claims.map((c) =>
                c.claimNumber === claimNumber ? { ...c, text: nextText } : c
              ),
            }
      )
    );
  };

  const handleAddClaim = (docketId: string, claim: UsptoClaimItem) => {
    setDockets((prev) =>
      prev.map((d) =>
        d.docketId !== docketId ? d : { ...d, claims: [...d.claims, claim] }
      )
    );
    notify(`Added Claim ${claim.claimNumber} to ${docketId} and updated § 101/§ 112 audit.`);
  };

  const handleExportSpecDraft = async (docket: UsptoPatentDocket, markdown: string) => {
    const sha256 = await computeSha256Hex(markdown);
    const stamped = `${markdown}\n\n<!-- SHA-256 Specification Digest: ${sha256} -->\n`;
    triggerDownload(`${docket.docketId}_USPTO_Spec_Draft.md`, stamped, 'text/markdown;charset=utf-8');
    notify(`Exported USPTO Patent Center specification draft for ${docket.docketId} (SHA-256: ${sha256.slice(0, 14)}…).`);
    emitAudit(
      `Exported USPTO Patent Specification Draft (${docket.docketId})`,
      `SHA-256 sealed specification & ${docket.claims.length} claims exported for Patent Center review.`,
      ['USPTO', '35-USC-112', 'PATENT-CENTER']
    );
  };

  const handleExportVirtualMarkingPortfolio = async () => {
    const payloadObj = {
      schema: 'aegiscore.uspto.virtual_patent_marking.v1',
      statute: '35 U.S.C. § 287(a) & EPC Art. 67',
      generatedAtUtc: new Date().toISOString(),
      assignee: 'AegisCore Systems Inc.',
      patentDockets: dockets.map((d) => ({
        docketId: d.docketId,
        applicationNumber: d.applicationNumber,
        title: d.title,
        stage: d.stage,
        cpcClasses: d.cpcClasses,
        techCenter: d.techCenter,
        artUnit: d.artUnit,
        filingDateUtc: d.filingDateUtc,
        mappedAegisModules: d.mappedAegisModules,
      })),
      trademarks: trademarks.map((tm) => ({
        markText: tm.markText,
        serialNumber: tm.serialNumber,
        registrationNumber: tm.registrationNumber || null,
        niceClasses: tm.niceClasses,
        status: tm.status,
      })),
    };
    const serialized = JSON.stringify(payloadObj, null, 2);
    const sha256 = await computeSha256Hex(serialized);
    const sealed = JSON.stringify({ ...payloadObj, integritySeal: { algorithm: 'SHA-256', digest: sha256 } }, null, 2);
    triggerDownload('AegisCore_USPTO_Virtual_Patent_Marking_35USC287a.json', sealed, 'application/json');
    notify(`Exported 35 U.S.C. § 287(a) Virtual Patent Marking & Trademark Register (SHA-256: ${sha256.slice(0, 14)}…).`);
    emitAudit(
      'Exported 35 U.S.C. § 287(a) Virtual Patent Marking Registry',
      `${dockets.length} USPTO patent dockets and ${trademarks.length} federal trademark filings sealed with SHA-256.`,
      ['USPTO', '35-USC-287A', 'VIRTUAL-MARKING']
    );
  };

  const handleExportIdsPackage = async () => {
    const payloadObj = {
      form: 'USPTO Form PTO/SB/08a (Information Disclosure Statement by Applicant)',
      authority: '37 C.F.R. § 1.56 & § 1.97',
      generatedAtUtc: new Date().toISOString(),
      citationCount: idsCitations.length,
      usPatents: idsCitations.filter((c) => c.category === 'US_PATENT'),
      usPatentPublications: idsCitations.filter((c) => c.category === 'US_PUB'),
      foreignPatentDocuments: idsCitations.filter((c) => c.category === 'FOREIGN_PATENT'),
      nonPatentLiteratureDocuments: idsCitations.filter((c) => c.category === 'NPL_STANDARD'),
    };
    const raw = JSON.stringify(payloadObj, null, 2);
    const sha256 = await computeSha256Hex(raw);
    const sealed = JSON.stringify({ ...payloadObj, integritySeal: { algorithm: 'SHA-256', digest: sha256 } }, null, 2);
    triggerDownload('AegisCore_USPTO_IDS_Form_PTO_SB_08a.json', sealed, 'application/json');
    notify(`Exported Form PTO/SB/08a IDS package (${idsCitations.length} references, SHA-256: ${sha256.slice(0, 14)}…).`);
    emitAudit(
      'Exported USPTO Form PTO/SB/08a Information Disclosure Statement',
      `${idsCitations.length} prior-art references exported under 37 C.F.R. § 1.56 Duty of Candor.`,
      ['USPTO', '37-CFR-1.56', 'IDS-SB08A']
    );
  };

  const handleExportAdsPackage = async (adsData: {
    applicantName: string;
    correspondenceFirm: string;
    customerNumber: string;
    inventorList: string;
    entityStatus: UsptoEntityStatus;
    claimPriorityApp: string;
    assignmentRecorded: boolean;
    estimatedTotalUsd: number;
  }) => {
    const payloadObj = {
      form: 'USPTO Application Data Sheet (Form PTO/AIA/14) & EPAS Assignment Cover Sheet',
      authority: '37 C.F.R. § 1.76, § 1.27, § 3.21',
      generatedAtUtc: new Date().toISOString(),
      ...adsData,
      portfolioDocketsIncluded: dockets.map((d) => d.docketId),
    };
    const raw = JSON.stringify(payloadObj, null, 2);
    const sha256 = await computeSha256Hex(raw);
    const sealed = JSON.stringify({ ...payloadObj, integritySeal: { algorithm: 'SHA-256', digest: sha256 } }, null, 2);
    triggerDownload('AegisCore_USPTO_ADS_PTO_AIA_14_Package.json', sealed, 'application/json');
    notify(`Downloaded sealed Form PTO/AIA/14 ADS & Assignment package (SHA-256: ${sha256.slice(0, 14)}…).`);
    emitAudit(
      'Exported USPTO Application Data Sheet (PTO/AIA/14)',
      `Applicant ${adsData.applicantName} (${adsData.entityStatus} Entity) · Est. USPTO Fees $${adsData.estimatedTotalUsd.toLocaleString('en-US')}.`,
      ['USPTO', 'PTO-AIA-14', '37-CFR-1.76']
    );
  };

  const handleToggleTradeSecretAccess = (id: string) => {
    setTradeSecrets((prev) =>
      prev.map((item) =>
        item.id === id
          ? { ...item, accessControlsVerified: !item.accessControlsVerified }
          : item
      )
    );
  };

  const subTabs: { id: UsptoSubTab; label: string; count?: number }[] = [
    { id: 'dockets', label: 'Patent Dockets & Prosecution', count: dockets.length },
    { id: 'filing_docs', label: 'USPTO Filing Documentation (37 CFR)' },
    { id: 'claims', label: 'Claim Architect (§ 101 / § 112)' },
    { id: 'ids_prior_art', label: 'IDS (PTO/SB/08a) & OSS FTO', count: idsCitations.length },
    { id: 'fees_trademarks', label: 'Fee Estimator, ADS & Trademarks', count: trademarks.length },
    { id: 'trade_secrets', label: 'Trade Secret vs. Patent (DTSA)', count: tradeSecrets.length },
  ];

  return (
    <div className="space-y-6">
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="text-xs font-mono text-cyan-400">
            United States Patent and Trademark Office · Title 35 U.S.C. &amp; 37 C.F.R.
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-100">
            USPTO Intellectual Property &amp; Patent Office Command Center
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl">
            Manage utility and provisional patent dockets, run live 35 U.S.C. § 101 / § 112 claim readiness audits, assemble Form PTO/SB/08a Information Disclosure Statements, estimate USPTO statutory fees, and enforce DTSA trade secret boundaries.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => {
              setActiveSubTab('dockets');
              setShowNewDisclosure(true);
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-xs font-semibold text-slate-100 whitespace-nowrap shrink-0 cursor-pointer transition-colors"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400" />
            <span>File New Disclosure</span>
          </button>

          <button
            type="button"
            onClick={handleExportVirtualMarkingPortfolio}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white whitespace-nowrap shrink-0 cursor-pointer transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export 35 U.S.C. § 287(a) Registry</span>
          </button>
        </div>
      </div>

      {/* Confirmation Banner */}
      {statusBanner && (
        <div
          role="status"
          className="flex items-center justify-between gap-3 px-4 py-2.5 rounded-lg bg-emerald-950/40 border border-emerald-500/40 text-xs text-emerald-200"
        >
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{statusBanner}</span>
          </div>
          <button
            type="button"
            onClick={() => setStatusBanner(null)}
            className="text-emerald-300 hover:text-white text-[11px] font-medium cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Executive KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3">
        <div className="p-4 rounded-lg bg-slate-900/60 border border-slate-800">
          <div className="text-xs text-slate-400">USPTO Patent Dockets</div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-slate-100">
            {kpiMetrics.totalDockets}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            {kpiMetrics.trackOneCount} Track One · {kpiMetrics.allowedOrIssued} Allowed/Issued
          </div>
        </div>

        <div className="p-4 rounded-lg bg-slate-900/60 border border-slate-800">
          <div className="text-xs text-slate-400">Rule 56 IDS References</div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-slate-100">
            {idsCitations.length}
          </div>
          <div
            className={`text-[11px] mt-0.5 ${
              kpiMetrics.pendingIds > 0 ? 'text-amber-400' : 'text-emerald-400'
            }`}
          >
            {kpiMetrics.pendingIds} pending SB/08a submission
          </div>
        </div>

        <div className="p-4 rounded-lg bg-slate-900/60 border border-slate-800">
          <div className="text-xs text-slate-400">Federal Trademarks</div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-slate-100">
            {kpiMetrics.activeTrademarks}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            Nice Classes 009, 042 &amp; 045
          </div>
        </div>

        <div className="p-4 rounded-lg bg-slate-900/60 border border-slate-800">
          <div className="text-xs text-slate-400">DTSA Trade Secrets</div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-slate-100">
            {kpiMetrics.dtsaSecrets}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">18 U.S.C. § 1836 partitioned</div>
        </div>

        <div className="p-4 rounded-lg bg-slate-900/60 border border-slate-800 col-span-2 md:col-span-1">
          <div className="text-xs text-slate-400">OSS FTO Clean-Room</div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-emerald-400">
            0 Taint
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            Apache-2.0 § 3 &amp; BSD verified
          </div>
        </div>
      </div>

      {/* Sub-Navigation Segmented Bar */}
      <div
        role="tablist"
        aria-label="USPTO IP Command Center sections"
        className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-900 border border-slate-800"
      >
        {subTabs.map((tab) => {
          const active = activeSubTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setActiveSubTab(tab.id)}
              className={`px-3 py-2 rounded-md text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer transition-colors flex items-center gap-2 ${
                active
                  ? 'bg-slate-800 text-cyan-300 shadow-sm'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/40'
              }`}
            >
              <span>{tab.label}</span>
              {typeof tab.count === 'number' && (
                <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                  {tab.count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* TAB 1: Patent Dockets & Prosecution */}
      {activeSubTab === 'dockets' && (
        <div className="space-y-5">
          {/* New Invention Disclosure Form */}
          {showNewDisclosure && (
            <form
              onSubmit={handleCreateDisclosure}
              className="p-5 rounded-lg bg-slate-900 border border-slate-700 space-y-4 text-xs"
            >
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div className="flex items-center gap-2">
                  <FileCheck2 className="w-4 h-4 text-cyan-400" />
                  <h3 className="text-sm font-semibold text-slate-100">
                    New USPTO Invention Disclosure &amp; Docket Intake
                  </h3>
                </div>
                <span className="text-[11px] text-slate-400">
                  Human Inventorship Required (35 U.S.C. § 115 · Thaler v. Vidal)
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <label className="space-y-1 block md:col-span-2">
                  <span className="text-slate-400">Invention Title *</span>
                  <input
                    required
                    value={newTitle}
                    onChange={(e) => setNewTitle(e.target.value)}
                    placeholder="e.g. Deterministic Post-Quantum eBPF Packet Attestation Pipeline"
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
                  />
                </label>

                <label className="space-y-1 block">
                  <span className="text-slate-400">USPTO Filing Pathway</span>
                  <select
                    value={newFilingType}
                    onChange={(e) => setNewFilingType(e.target.value as UsptoFilingType)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
                  >
                    <option value="PROVISIONAL_111B">Provisional (35 U.S.C. § 111(b))</option>
                    <option value="NON_PROVISIONAL_111A">Non-Provisional Utility (§ 111(a))</option>
                    <option value="PCT_NATIONAL_371">PCT National Stage (§ 371)</option>
                    <option value="CONTINUATION_120">Continuation / Divisional (§ 120)</option>
                  </select>
                </label>

                <label className="space-y-1 block">
                  <span className="text-slate-400">Entity Status</span>
                  <select
                    value={newEntityStatus}
                    onChange={(e) => setNewEntityStatus(e.target.value as UsptoEntityStatus)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
                  >
                    <option value="MICRO">Micro Entity (80% Discount)</option>
                    <option value="SMALL">Small Entity (60% Discount)</option>
                    <option value="LARGE">Large Entity (Standard)</option>
                  </select>
                </label>

                <label className="space-y-1 block">
                  <span className="text-slate-400">Suggested CPC Classes</span>
                  <input
                    value={newCpc}
                    onChange={(e) => setNewCpc(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono"
                  />
                </label>

                <label className="space-y-1 block">
                  <span className="text-slate-400">Named Inventors (semicolon separated)</span>
                  <input
                    value={newInventors}
                    onChange={(e) => setNewInventors(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
                  />
                </label>

                <label className="space-y-1 block md:col-span-3">
                  <span className="text-slate-400">Technical Scope &amp; § 101 Technological Improvement</span>
                  <input
                    value={newTechImprovement}
                    onChange={(e) => setNewTechImprovement(e.target.value)}
                    placeholder="Describe concrete improvement to computer/network functionality (latency, kernel isolation, cryptographic proof)..."
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
                  />
                </label>

                <label className="space-y-1 block md:col-span-3">
                  <span className="text-slate-400">Draft Independent Claim 1 (Optional — auto-synthesized if blank)</span>
                  <textarea
                    rows={2}
                    value={newIndependentClaim}
                    onChange={(e) => setNewIndependentClaim(e.target.value)}
                    placeholder="A computer-implemented cybersecurity system comprising: a hardware processor configured to..."
                    className="w-full p-2.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono"
                  />
                </label>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800">
                <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={newTrackOne}
                    onChange={(e) => setNewTrackOne(e.target.checked)}
                    className="accent-cyan-500"
                  />
                  <span>Request Track One Prioritized Examination (37 C.F.R. § 1.102(e))</span>
                </label>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setShowNewDisclosure(false)}
                    className="px-3 py-1.5 rounded-lg border border-slate-700 text-slate-300 hover:bg-slate-800 cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold cursor-pointer"
                  >
                    Create USPTO Docket
                  </button>
                </div>
              </div>
            </form>
          )}

          {/* Filter & Search Bar */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search docket ID, serial no., CPC code, title, or inventor..."
                className="w-full pl-8 pr-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-900 border border-slate-800">
              {(
                [
                  ['ALL', 'All Stages'],
                  ['DISCLOSURE_CAPTURED', 'Disclosures'],
                  ['PROVISIONAL_FILED', 'Provisional'],
                  ['NON_PROVISIONAL_FILED', 'Non-Provisional'],
                  ['NON_FINAL_OA', 'Office Action'],
                  ['NOTICE_OF_ALLOWANCE', 'Allowed'],
                ] as const
              ).map(([code, label]) => (
                <button
                  key={code}
                  type="button"
                  onClick={() => setStageFilter(code)}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-medium whitespace-nowrap cursor-pointer transition-colors ${
                    stageFilter === code
                      ? 'bg-slate-800 text-cyan-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {/* Patent Dockets List */}
          <div className="rounded-lg border border-slate-800 bg-slate-900/40 divide-y divide-slate-800">
            {filteredDockets.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400">
                No USPTO patent dockets match your current filter.
              </div>
            ) : (
              filteredDockets.map((docket) => {
                const isExpanded = expandedDocketId === docket.docketId;
                const stageColor =
                  docket.stage === 'NOTICE_OF_ALLOWANCE' || docket.stage === 'ISSUED_PATENT'
                    ? 'text-emerald-400'
                    : docket.stage === 'NON_FINAL_OA' || docket.stage === 'FINAL_OA_OR_RCE'
                    ? 'text-amber-400'
                    : 'text-cyan-300';

                return (
                  <div key={docket.docketId} className="p-4 space-y-3">
                    <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3">
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-slate-400">
                          <span className="font-mono font-bold text-cyan-300">
                            {docket.docketId}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono tabular-nums text-slate-300">
                            App. {docket.applicationNumber}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono">AU {docket.artUnit}</span>
                          <span aria-hidden="true">·</span>
                          <span className={`font-medium ${stageColor}`}>
                            {STAGE_LABELS[docket.stage]}
                          </span>
                          {docket.trackOnePrioritized && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="text-emerald-400 font-medium">
                                Track One Prioritized
                              </span>
                            </>
                          )}
                        </div>

                        <h3 className="text-sm font-semibold text-slate-100 leading-snug">
                          {docket.title}
                        </h3>
                        <p className="text-xs text-slate-400">{docket.shortScope}</p>

                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-slate-400 pt-0.5">
                          <span className="font-mono text-slate-300">
                            CPC: {docket.cpcClasses.join(', ')}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span>
                            Next Action:{' '}
                            <strong className="font-mono tabular-nums text-slate-200">
                              {docket.nextStatutoryActionDateUtc}
                            </strong>{' '}
                            ({docket.nextStatutoryActionLabel})
                          </span>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedClaimDocketId(docket.docketId);
                            setActiveSubTab('claims');
                          }}
                          className="px-2.5 py-1.5 rounded-md border border-slate-700 bg-slate-900 hover:bg-slate-800 text-[11px] font-medium text-slate-200 whitespace-nowrap cursor-pointer"
                        >
                          Audit Claims ({docket.claims.length})
                        </button>

                        <button
                          type="button"
                          onClick={() =>
                            handleExportSpecDraft(
                              docket,
                              buildUsptoProvisionalSpecMarkdown(docket)
                            )
                          }
                          className="px-2.5 py-1.5 rounded-md border border-slate-700 bg-slate-900 hover:bg-slate-800 text-[11px] font-medium text-cyan-300 whitespace-nowrap cursor-pointer"
                        >
                          Export Spec
                        </button>

                        <button
                          type="button"
                          onClick={() =>
                            setExpandedDocketId(isExpanded ? null : docket.docketId)
                          }
                          aria-expanded={isExpanded}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-slate-700 bg-slate-950 hover:bg-slate-800 text-[11px] font-medium text-slate-300 whitespace-nowrap cursor-pointer"
                        >
                          <span>{isExpanded ? 'Hide Details' : 'Prosecution Details'}</span>
                          {isExpanded ? (
                            <ChevronUp className="w-3.5 h-3.5" />
                          ) : (
                            <ChevronDown className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                    </div>

                    {isExpanded && (
                      <div className="pt-3 border-t border-slate-800/80 grid grid-cols-1 lg:grid-cols-3 gap-4 text-xs">
                        <div className="space-y-2 lg:col-span-2">
                          <div>
                            <div className="text-[11px] font-medium text-slate-400">
                              Abstract &amp; § 101 Technological Improvement
                            </div>
                            <p className="text-slate-300 mt-1 leading-relaxed">
                              {docket.abstractText}
                            </p>
                            <p className="text-emerald-300/90 mt-1.5">
                              § 101 Technical Anchor: {docket.technicalImprovement101}
                            </p>
                          </div>

                          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-slate-400 pt-1">
                            <span>Inventors: {docket.inventors.join('; ')}</span>
                            <span aria-hidden="true">·</span>
                            <span>Assignee: {docket.assignee}</span>
                            <span aria-hidden="true">·</span>
                            <span>
                              Modules:{' '}
                              <span className="font-mono text-cyan-300">
                                {docket.mappedAegisModules.join(', ')}
                              </span>
                            </span>
                          </div>
                        </div>

                        <div className="space-y-2 border-t lg:border-t-0 lg:border-l border-slate-800 pt-3 lg:pt-0 lg:pl-4">
                          <div className="text-[11px] font-medium text-slate-400">
                            USPTO Prosecution Telemetry
                          </div>
                          <div className="space-y-1 text-[11px]">
                            <div className="flex justify-between">
                              <span className="text-slate-400">Confirmation No.</span>
                              <span className="font-mono tabular-nums text-slate-200">
                                {docket.confirmationNumber}
                              </span>
                            </div>
                            <div className="flex justify-between">
                              <span className="text-slate-400">Filing Date</span>
                              <span className="font-mono tabular-nums text-slate-200">
                                {docket.filingDateUtc}
                              </span>
                            </div>
                            <div className="flex justify-between">
                              <span className="text-slate-400">Entity Status</span>
                              <span className="font-mono text-slate-200">{docket.entityStatus}</span>
                            </div>
                            <div className="flex justify-between">
                              <span className="text-slate-400">Non-Publication (§ 122(b))</span>
                              <span className="font-mono text-slate-200">
                                {docket.nonPublicationRequest ? 'Requested (US-Only)' : 'Standard 18-Mo Pub'}
                              </span>
                            </div>
                            {docket.maintenanceSchedule && (
                              <div className="pt-1 text-slate-400">
                                Maintenance (3.5 / 7.5 / 11.5 yr):{' '}
                                <span className="font-mono tabular-nums text-slate-300">
                                  {docket.maintenanceSchedule.year3_5DueUtc.slice(0, 4)} /{' '}
                                  {docket.maintenanceSchedule.year7_5DueUtc.slice(0, 4)} /{' '}
                                  {docket.maintenanceSchedule.year11_5DueUtc.slice(0, 4)}
                                </span>
                              </div>
                            )}
                          </div>

                          <div className="pt-2 flex items-center justify-between gap-2">
                            <span className="text-[11px] text-slate-400 truncate">
                              {docket.examinerStatus}
                            </span>
                            {docket.stage !== 'ISSUED_PATENT' && (
                              <button
                                type="button"
                                onClick={() => handleAdvanceStage(docket.docketId)}
                                className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] font-medium text-cyan-300 whitespace-nowrap shrink-0 cursor-pointer"
                              >
                                Advance Stage
                              </button>
                            )}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* TAB 1B: USPTO Filing Documentation Suite (37 CFR / MPEP) */}
      {activeSubTab === 'filing_docs' && (
        <UsptoDocumentationSuitePanel
          dockets={dockets}
          citations={idsCitations}
          selectedDocketId={selectedClaimDocketId}
          onSelectDocket={setSelectedClaimDocketId}
          onNotify={notify}
        />
      )}

      {/* TAB 2: Claim Architect & § 101 / § 112 Audit */}
      {activeSubTab === 'claims' && (
        <UsptoClaimArchitectPanel
          dockets={dockets}
          selectedDocketId={selectedClaimDocketId}
          onSelectDocket={setSelectedClaimDocketId}
          onUpdateClaimText={handleUpdateClaimText}
          onAddClaim={handleAddClaim}
          onExportSpecDraft={handleExportSpecDraft}
        />
      )}

      {/* TAB 3: IDS (Form PTO/SB/08a) & Prior Art / OSS FTO */}
      {activeSubTab === 'ids_prior_art' && (
        <UsptoIdsAndFtoPanel
          citations={idsCitations}
          dockets={dockets}
          onAddCitation={(citation) => {
            setIdsCitations((prev) => [citation, ...prev]);
            notify(`Logged prior art reference ${citation.documentNumber} to Rule 56 IDS ledger.`);
          }}
          onToggleSubmitted={(id) => {
            setIdsCitations((prev) =>
              prev.map((c) =>
                c.id === id ? { ...c, submittedOnSb08a: !c.submittedOnSb08a } : c
              )
            );
          }}
          onExportIdsPackage={handleExportIdsPackage}
        />
      )}

      {/* TAB 4: Fee Calculator, ADS & Federal Trademarks */}
      {activeSubTab === 'fees_trademarks' && (
        <UsptoFeesAdsTrademarksPanel
          trademarks={trademarks}
          onAddTrademark={(tm) => {
            setTrademarks((prev) => [tm, ...prev]);
            notify(`Added USPTO trademark record ${tm.markText} (${tm.serialNumber}).`);
          }}
          onExportAdsPackage={handleExportAdsPackage}
        />
      )}

      {/* TAB 5: Trade Secret vs. Patent Partitioning (DTSA) */}
      {activeSubTab === 'trade_secrets' && (
        <div className="space-y-5">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <Lock className="w-4 h-4 text-cyan-400" />
                <h3 className="text-base font-semibold text-slate-100">
                  Trade Secret vs. USPTO Patent Partitioning Matrix (DTSA 18 U.S.C. § 1836)
                </h3>
              </div>
              <p className="text-xs text-slate-400">
                Partition externally observable protocols (file at USPTO under 35 U.S.C. § 111) from internal black-box scoring weights and deception signatures (protect under Federal DTSA to avoid 18-month § 122(b) public disclosure).
              </p>
            </div>
            <div className="text-xs text-slate-400 shrink-0 font-mono">
              Non-Publication Option: 35 U.S.C. § 122(b)(2)(B)(i)
            </div>
          </div>

          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/40">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] text-slate-400 bg-slate-900/70">
                  <th className="py-2.5 px-3 font-medium">AegisCore Technical Asset</th>
                  <th className="py-2.5 px-3 font-medium">Recommended IP Regime</th>
                  <th className="py-2.5 px-3 font-medium">Detectability &amp; RE Risk</th>
                  <th className="py-2.5 px-3 font-medium">Statutory Basis &amp; Strategic Rationale</th>
                  <th className="py-2.5 px-3 font-medium text-right">Reasonable Measures (DTSA)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {tradeSecrets.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-900/60 align-top">
                    <td className="py-3 px-3 max-w-xs">
                      <div className="font-semibold text-slate-100">{item.assetName}</div>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                        {item.aegisComponent}
                      </div>
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      <span
                        className={`font-medium ${
                          item.recommendedProtection === 'USPTO_UTILITY_PATENT'
                            ? 'text-cyan-300'
                            : item.recommendedProtection === 'DTSA_TRADE_SECRET'
                            ? 'text-amber-300'
                            : 'text-emerald-400'
                        }`}
                      >
                        {item.recommendedProtection === 'USPTO_UTILITY_PATENT'
                          ? 'USPTO Utility Patent'
                          : item.recommendedProtection === 'DTSA_TRADE_SECRET'
                          ? 'DTSA Trade Secret'
                          : 'Hybrid (Patent + Secret)'}
                      </span>
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap text-[11px]">
                      <div className="text-slate-200">
                        {item.detectabilityScore.replace(/_/g, ' ')}
                      </div>
                      <div className="text-slate-400 mt-0.5">
                        RE Risk: <span className="font-mono">{item.reverseEngineeringRisk}</span>
                      </div>
                    </td>
                    <td className="py-3 px-3 max-w-md">
                      <div className="font-mono text-[11px] text-slate-300">
                        {item.statutoryBasis}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-1">{item.rationale}</div>
                    </td>
                    <td className="py-3 px-3 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => handleToggleTradeSecretAccess(item.id)}
                        className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-medium cursor-pointer transition-colors ${
                          item.accessControlsVerified
                            ? 'border-emerald-500/40 bg-emerald-950/40 text-emerald-300 hover:bg-emerald-950/70'
                            : 'border-amber-500/40 bg-amber-950/40 text-amber-300 hover:bg-amber-950/70'
                        }`}
                      >
                        <ShieldCheck className="w-3 h-3" />
                        <span>
                          {item.accessControlsVerified ? 'RBAC & NDA Verified' : 'Verify Controls'}
                        </span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="p-4 rounded-lg bg-slate-900/50 border border-slate-800 text-xs text-slate-400 flex items-start gap-3">
            <Scale className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
            <p className="leading-relaxed">
              <strong className="text-slate-200">Counsel Review Notice:</strong> All USPTO dockets, claim readiness audits, fee estimates, and Form PTO/SB/08a or PTO/AIA/14 packages generated by AegisCore are operational engineering and IP-management drafts intended for review and submission by a USPTO-registered patent attorney or patent agent via Patent Center (37 C.F.R. § 1.31).
            </p>
          </div>
        </div>
      )}
    </div>
  );
};
