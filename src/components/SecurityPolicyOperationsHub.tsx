import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  BookOpen,
  Check,
  ClipboardCheck,
  Copy,
  Download,
  Layers,
  Lightbulb,
  Plus,
  Radar,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Users,
  Wrench,
} from 'lucide-react';
import { useI18n } from '../i18n/translations';
import { AppNavTab } from './TopNav';
import {
  ArchitectureDeliveryItem,
  ArchitectureStage,
  AuditFindingItem,
  AuditRemediationStatus,
  DerogationStatus,
  INITIAL_ARCHITECTURE_DELIVERIES,
  INITIAL_AUDIT_FINDINGS,
  INITIAL_DEROGATIONS,
  INITIAL_INNOVATION_PROPOSALS,
  INITIAL_L1_CONTROLS,
  INITIAL_MCO_ITEMS,
  INITIAL_POLICY_DOMAINS,
  INITIAL_SECURITY_GUIDES,
  INITIAL_TEAM_TRACKS,
  INITIAL_TECH_WATCH,
  InnovationProposalItem,
  Level1ControlItem,
  McoInfrastructureItem,
  McoTicketStatus,
  PolicyControlStatus,
  PolicyDerogationItem,
  SECURITY_POLICY_OPS_UI,
  SecurityGuideItem,
  SecurityPolicyDomainItem,
  TOOLS_ENVIRONMENT_CATALOG,
  TechWatchAdoption,
  TechWatchItem,
  TechnicalTeamTrack,
} from '../data/securityPolicyOpsI18n';

interface SecurityPolicyOperationsHubProps {
  onNavigateTab?: (tab: AppNavTab) => void;
}

type HubSectionTab =
  | 'policy_controls'
  | 'derogations'
  | 'mco_audits'
  | 'guides_advisory'
  | 'arch_teams_tools';

interface PersistedOpsState {
  policies: SecurityPolicyDomainItem[];
  controls: Level1ControlItem[];
  derogations: PolicyDerogationItem[];
  mcoItems: McoInfrastructureItem[];
  audits: AuditFindingItem[];
  guides: SecurityGuideItem[];
  innovations: InnovationProposalItem[];
  techWatch: TechWatchItem[];
  architectures: ArchitectureDeliveryItem[];
  teams: TechnicalTeamTrack[];
}

const STORAGE_KEY = 'aegiscore_security_policy_ops_v2';

function loadInitialState(): PersistedOpsState {
  const defaults: PersistedOpsState = {
    policies: INITIAL_POLICY_DOMAINS,
    controls: INITIAL_L1_CONTROLS,
    derogations: INITIAL_DEROGATIONS,
    mcoItems: INITIAL_MCO_ITEMS,
    audits: INITIAL_AUDIT_FINDINGS,
    guides: INITIAL_SECURITY_GUIDES,
    innovations: INITIAL_INNOVATION_PROPOSALS,
    techWatch: INITIAL_TECH_WATCH,
    architectures: INITIAL_ARCHITECTURE_DELIVERIES,
    teams: INITIAL_TEAM_TRACKS,
  };
  if (typeof window === 'undefined') return defaults;
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return defaults;
    const parsed = JSON.parse(raw) as Partial<PersistedOpsState>;
    return {
      policies: Array.isArray(parsed.policies) && parsed.policies.length > 0 ? parsed.policies : defaults.policies,
      controls: Array.isArray(parsed.controls) && parsed.controls.length > 0 ? parsed.controls : defaults.controls,
      derogations: Array.isArray(parsed.derogations) && parsed.derogations.length > 0 ? parsed.derogations : defaults.derogations,
      mcoItems: Array.isArray(parsed.mcoItems) && parsed.mcoItems.length > 0 ? parsed.mcoItems : defaults.mcoItems,
      audits: Array.isArray(parsed.audits) && parsed.audits.length > 0 ? parsed.audits : defaults.audits,
      guides: Array.isArray(parsed.guides) && parsed.guides.length > 0 ? parsed.guides : defaults.guides,
      innovations: Array.isArray(parsed.innovations) && parsed.innovations.length > 0 ? parsed.innovations : defaults.innovations,
      techWatch: Array.isArray(parsed.techWatch) && parsed.techWatch.length > 0 ? parsed.techWatch : defaults.techWatch,
      architectures: Array.isArray(parsed.architectures) && parsed.architectures.length > 0 ? parsed.architectures : defaults.architectures,
      teams: Array.isArray(parsed.teams) && parsed.teams.length > 0 ? parsed.teams : defaults.teams,
    };
  } catch {
    return defaults;
  }
}

const STAGE_ORDER: ArchitectureStage[] = ['hld', 'lld', 'build', 'run'];
const ADOPTION_ORDER: TechWatchAdoption[] = ['adopt', 'pilot', 'monitor'];
const TICKET_ORDER: McoTicketStatus[] = ['open', 'in_progress', 'resolved'];
const REMEDIATION_ORDER: AuditRemediationStatus[] = ['open', 'in_remediation', 'verified_closed'];

export const SecurityPolicyOperationsHub: React.FC<SecurityPolicyOperationsHubProps> = ({
  onNavigateTab,
}) => {
  const { lang } = useI18n();
  const ui = SECURITY_POLICY_OPS_UI[lang];

  const [activeTab, setActiveTab] = useState<HubSectionTab>('policy_controls');
  const [state, setState] = useState<PersistedOpsState>(loadInitialState);

  const [frequencyFilter, setFrequencyFilter] = useState<'all' | 'weekly' | 'monthly' | 'quarterly'>('all');
  const [auditTypeFilter, setAuditTypeFilter] = useState<'all' | 'internal' | 'external'>('all');
  const [toolDomainFilter, setToolDomainFilter] = useState<
    'all' | 'firewall' | 'load_balancing' | 'datacenter_lan' | 'governance_ops'
  >('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [copiedGuideId, setCopiedGuideId] = useState<string | null>(null);
  const [exportedNotice, setExportedNotice] = useState<boolean>(false);

  const [showNewDerogationForm, setShowNewDerogationForm] = useState<boolean>(false);
  const [newDerogTitle, setNewDerogTitle] = useState<string>('');
  const [newDerogClause, setNewDerogClause] = useState<string>('PSSI-NET-01 §4.1');
  const [newDerogRequester, setNewDerogRequester] = useState<string>('');
  const [newDerogJustification, setNewDerogJustification] = useState<string>('');
  const [newDerogCompensating, setNewDerogCompensating] = useState<string>('');
  const [newDerogRisk, setNewDerogRisk] = useState<'critical' | 'high' | 'medium'>('high');
  const [newDerogExpiry, setNewDerogExpiry] = useState<string>('2027-03-31');

  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const exportTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // Ignore storage quota errors
    }
  }, [state]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      if (exportTimerRef.current) clearTimeout(exportTimerRef.current);
    };
  }, []);

  const kpis = useMemo(() => {
    const avgCompliance = Math.round(
      state.policies.reduce((acc, p) => acc + p.compliancePct, 0) / Math.max(1, state.policies.length)
    );
    const compliantControls = state.controls.filter((c) => c.status === 'compliant').length;
    const pendingDerogations = state.derogations.filter((d) => d.status === 'pending').length;
    const avgUptime = (
      state.mcoItems.reduce((acc, m) => acc + m.uptimePct, 0) / Math.max(1, state.mcoItems.length)
    ).toFixed(2);
    const closedAudits = state.audits.filter((a) => a.status === 'verified_closed').length;
    const publishedGuides = state.guides.filter((g) => g.published).length;

    return {
      avgCompliance,
      compliantControls,
      totalControls: state.controls.length,
      pendingDerogations,
      avgUptime,
      closedAudits,
      totalAudits: state.audits.length,
      publishedGuides,
      totalGuides: state.guides.length,
    };
  }, [state]);

  const normalizedSearch = searchQuery.trim().toLowerCase();

  const filteredControls = useMemo(() => {
    return state.controls.filter((ctl) => {
      if (frequencyFilter !== 'all' && ctl.frequency !== frequencyFilter) return false;
      if (!normalizedSearch) return true;
      const haystack = `${ctl.code} ${ctl.title[lang]} ${ctl.description[lang]} ${ctl.owner[lang]}`.toLowerCase();
      return haystack.includes(normalizedSearch);
    });
  }, [state.controls, frequencyFilter, normalizedSearch, lang]);

  const filteredAudits = useMemo(() => {
    return state.audits.filter((aud) => {
      if (auditTypeFilter !== 'all' && aud.auditType !== auditTypeFilter) return false;
      if (!normalizedSearch) return true;
      const haystack = `${aud.auditCode} ${aud.auditorBody[lang]} ${aud.recommendation[lang]} ${aud.framework}`.toLowerCase();
      return haystack.includes(normalizedSearch);
    });
  }, [state.audits, auditTypeFilter, normalizedSearch, lang]);

  const filteredTools = useMemo(() => {
    return TOOLS_ENVIRONMENT_CATALOG.filter((tool) => {
      if (toolDomainFilter !== 'all' && tool.domain !== toolDomainFilter) return false;
      if (!normalizedSearch) return true;
      const haystack = `${tool.name} ${tool.operationalRole[lang]} ${tool.environmentScope[lang]}`.toLowerCase();
      return haystack.includes(normalizedSearch);
    });
  }, [toolDomainFilter, normalizedSearch, lang]);

  const handleTogglePolicyEnforced = (id: string) => {
    const today = new Date().toISOString().slice(0, 10);
    setState((prev) => ({
      ...prev,
      policies: prev.policies.map((p) =>
        p.id === id
          ? {
              ...p,
              enforced: !p.enforced,
              compliancePct: !p.enforced ? Math.min(100, p.compliancePct + 5) : Math.max(70, p.compliancePct - 5),
              lastVerified: today,
            }
          : p
      ),
    }));
  };

  const handleSetControlStatus = (id: string, status: PolicyControlStatus) => {
    const today = new Date().toISOString().slice(0, 10);
    setState((prev) => ({
      ...prev,
      controls: prev.controls.map((c) => (c.id === id ? { ...c, status, lastRunDate: today } : c)),
    }));
  };

  const handleSetDerogationStatus = (id: string, status: DerogationStatus) => {
    setState((prev) => ({
      ...prev,
      derogations: prev.derogations.map((d) => (d.id === id ? { ...d, status } : d)),
    }));
  };

  const handleCreateDerogation = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newDerogTitle.trim() || !newDerogRequester.trim()) return;
    const makeLocalized = (text: string) => ({
      en: text,
      fr: text,
      de: text,
      es: text,
      ja: text,
    });
    const nextRef = `DER-2026-${String(16 + state.derogations.length).padStart(3, '0')}`;
    const entry: PolicyDerogationItem = {
      id: `DER-${Date.now()}`,
      reference: nextRef,
      title: makeLocalized(newDerogTitle.trim()),
      policyClause: newDerogClause.trim() || 'PSSI-GEN-01',
      requester: makeLocalized(newDerogRequester.trim()),
      businessJustification: makeLocalized(newDerogJustification.trim() || '—'),
      compensatingControls: makeLocalized(newDerogCompensating.trim() || '—'),
      riskLevel: newDerogRisk,
      expiryDate: newDerogExpiry || '2027-03-31',
      status: 'pending',
    };
    setState((prev) => ({ ...prev, derogations: [entry, ...prev.derogations] }));
    setNewDerogTitle('');
    setNewDerogRequester('');
    setNewDerogJustification('');
    setNewDerogCompensating('');
    setShowNewDerogationForm(false);
  };

  const handleAdvanceMcoTicket = (id: string) => {
    setState((prev) => ({
      ...prev,
      mcoItems: prev.mcoItems.map((item) => {
        if (item.id !== id) return item;
        const nextStatus = TICKET_ORDER[(TICKET_ORDER.indexOf(item.ticketStatus) + 1) % TICKET_ORDER.length];
        return {
          ...item,
          ticketStatus: nextStatus,
          openIncidents: nextStatus === 'resolved' ? 0 : Math.max(1, item.openIncidents),
        };
      }),
    }));
  };

  const handleAdvanceAudit = (id: string) => {
    setState((prev) => ({
      ...prev,
      audits: prev.audits.map((aud) => {
        if (aud.id !== id) return aud;
        const nextStatus =
          REMEDIATION_ORDER[(REMEDIATION_ORDER.indexOf(aud.status) + 1) % REMEDIATION_ORDER.length];
        const nextProgress = nextStatus === 'open' ? 25 : nextStatus === 'in_remediation' ? 75 : 100;
        return { ...aud, status: nextStatus, progressPct: nextProgress };
      }),
    }));
  };

  const handleCopyGuide = (guide: SecurityGuideItem) => {
    const text = [
      `${guide.docCode} (${guide.version}) — ${guide.title[lang]}`,
      `${ui.labels.owner}: ${guide.audience[lang]}`,
      guide.summary[lang],
      '',
      ...guide.keyClauses[lang].map((clause, idx) => `${idx + 1}. ${clause}`),
    ].join('\n');
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedGuideId(guide.id);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => setCopiedGuideId(null), 1800);
  };

  const handleToggleInnovationEndorse = (id: string) => {
    setState((prev) => ({
      ...prev,
      innovations: prev.innovations.map((inn) =>
        inn.id === id ? { ...inn, endorsed: !inn.endorsed } : inn
      ),
    }));
  };

  const handleCycleTechWatch = (id: string) => {
    setState((prev) => ({
      ...prev,
      techWatch: prev.techWatch.map((tw) => {
        if (tw.id !== id) return tw;
        const next = ADOPTION_ORDER[(ADOPTION_ORDER.indexOf(tw.adoption) + 1) % ADOPTION_ORDER.length];
        return { ...tw, adoption: next };
      }),
    }));
  };

  const handleAdvanceArchitectureStage = (id: string) => {
    setState((prev) => ({
      ...prev,
      architectures: prev.architectures.map((arc) => {
        if (arc.id !== id) return arc;
        const next = STAGE_ORDER[(STAGE_ORDER.indexOf(arc.stage) + 1) % STAGE_ORDER.length];
        return { ...arc, stage: next };
      }),
    }));
  };

  const handleCompleteTeamDeliverable = (id: string) => {
    setState((prev) => ({
      ...prev,
      teams: prev.teams.map((tm) => {
        if (tm.id !== id) return tm;
        const nextCompleted = tm.completedTasks >= tm.totalTasks ? 0 : tm.completedTasks + 1;
        return { ...tm, completedTasks: nextCompleted };
      }),
    }));
  };

  const handleResetState = () => {
    const fresh: PersistedOpsState = {
      policies: INITIAL_POLICY_DOMAINS,
      controls: INITIAL_L1_CONTROLS,
      derogations: INITIAL_DEROGATIONS,
      mcoItems: INITIAL_MCO_ITEMS,
      audits: INITIAL_AUDIT_FINDINGS,
      guides: INITIAL_SECURITY_GUIDES,
      innovations: INITIAL_INNOVATION_PROPOSALS,
      techWatch: INITIAL_TECH_WATCH,
      architectures: INITIAL_ARCHITECTURE_DELIVERIES,
      teams: INITIAL_TEAM_TRACKS,
    };
    setState(fresh);
    setFrequencyFilter('all');
    setAuditTypeFilter('all');
    setToolDomainFilter('all');
    setSearchQuery('');
  };

  const handleExportDossier = () => {
    const nowIso = new Date().toISOString();
    const payload = {
      language: lang,
      exportedAtUtc: nowIso,
      title: ui.pageTitle,
      summary: kpis,
      policies: state.policies.map((p) => ({
        code: p.code,
        title: p.title[lang],
        scope: p.scope[lang],
        frameworkRef: p.frameworkRef,
        enforced: p.enforced,
        compliancePct: p.compliancePct,
        lastVerified: p.lastVerified,
      })),
      level1Controls: state.controls.map((c) => ({
        code: c.code,
        title: c.title[lang],
        frequency: ui.filters[c.frequency],
        owner: c.owner[lang],
        status: ui.statuses[c.status],
        lastRunDate: c.lastRunDate,
        evidence: c.evidenceSummary[lang],
      })),
      derogations: state.derogations.map((d) => ({
        reference: d.reference,
        title: d.title[lang],
        policyClause: d.policyClause,
        requester: d.requester[lang],
        riskLevel: ui.statuses[d.riskLevel],
        status: ui.statuses[d.status],
        expiryDate: d.expiryDate,
        compensatingControls: d.compensatingControls[lang],
      })),
      mcoInfrastructure: state.mcoItems.map((m) => ({
        assetName: m.assetName,
        vendorStack: m.vendorStack,
        uptimePct: m.uptimePct,
        activity: ui.statuses[m.activityType],
        ticket: m.activeTicketTitle[lang],
        status: ui.statuses[m.ticketStatus],
        slaTarget: m.slaTarget,
      })),
      auditsAndRemediation: state.audits.map((a) => ({
        auditCode: a.auditCode,
        type: ui.filters[a.auditType],
        auditor: a.auditorBody[lang],
        recommendation: a.recommendation[lang],
        severity: ui.statuses[a.severity],
        status: ui.statuses[a.status],
        progressPct: a.progressPct,
        dueDate: a.dueDate,
      })),
      securityGuides: state.guides.map((g) => ({
        docCode: g.docCode,
        version: g.version,
        title: g.title[lang],
        clauses: g.keyClauses[lang],
      })),
      innovations: state.innovations.map((inn) => ({
        title: inn.title[lang],
        endorsed: inn.endorsed,
        securityGain: inn.securityGain[lang],
        qualityGain: inn.qualityGain[lang],
        performanceGain: inn.performanceGain[lang],
        opexImpact: inn.opexImpact[lang],
      })),
      techWatch: state.techWatch.map((tw) => ({
        topic: tw.topic[lang],
        adoption: ui.statuses[tw.adoption],
        recommendation: tw.recommendation[lang],
      })),
      architectures: state.architectures.map((arc) => ({
        code: arc.code,
        title: arc.title[lang],
        stack: arc.stack,
        stage: arc.stage.toUpperCase(),
        deliverable: arc.deliverable[lang],
      })),
      teams: state.teams.map((tm) => ({
        team: tm.teamName[lang],
        members: tm.membersCount,
        slaHealthPct: tm.slaHealthPct,
        completedTasks: tm.completedTasks,
        totalTasks: tm.totalTasks,
      })),
      toolsEnvironment: TOOLS_ENVIRONMENT_CATALOG.map((tool) => ({
        name: tool.name,
        proficiency: ui.statuses[tool.proficiency],
        role: tool.operationalRole[lang],
        scope: tool.environmentScope[lang],
      })),
    };

    const json = JSON.stringify(payload, null, 2);
    try {
      const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `aegiscore-security-policy-ops-${lang}-${nowIso.slice(0, 10)}.json`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } catch {
      navigator.clipboard?.writeText(json).catch(() => {});
    }
    setExportedNotice(true);
    if (exportTimerRef.current) clearTimeout(exportTimerRef.current);
    exportTimerRef.current = setTimeout(() => setExportedNotice(false), 2200);
  };

  return (
    <div className="space-y-6" data-testid="security-policy-ops-hub">
      {/* Header */}
      <header className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
        <div className="flex flex-col xl:flex-row xl:items-start justify-between gap-4">
          <div className="space-y-2 max-w-4xl">
            <h1
              className="text-xl sm:text-2xl font-bold text-slate-100 tracking-tight"
              style={{ textWrap: 'balance' }}
            >
              {ui.pageTitle}
            </h1>
            <p className="text-sm text-slate-400 leading-relaxed">{ui.pageSubtitle}</p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleExportDossier}
              className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
            >
              {exportedNotice ? <Check className="w-3.5 h-3.5" /> : <Download className="w-3.5 h-3.5" />}
              <span>{exportedNotice ? ui.exportJsonSuccess : ui.exportJsonBtn}</span>
            </button>
            <button
              type="button"
              onClick={handleResetState}
              className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>{ui.resetDemoBtn}</span>
            </button>
          </div>
        </div>

        {/* KPI Summary Row (Flat hairline grid, tabular numerals, zero nested pills) */}
        <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-4 pt-5 border-t border-slate-800">
          <div className="space-y-1">
            <div className="text-xs text-slate-400">{ui.kpiPolicyCompliance}</div>
            <div className="text-xl font-bold font-mono tabular-nums text-emerald-400">
              {kpis.avgCompliance}%
            </div>
          </div>
          <div className="space-y-1">
            <div className="text-xs text-slate-400">{ui.kpiL1Controls}</div>
            <div className="text-xl font-bold font-mono tabular-nums text-cyan-400">
              {kpis.compliantControls} / {kpis.totalControls}
            </div>
          </div>
          <div className="space-y-1">
            <div className="text-xs text-slate-400">{ui.kpiPendingDerogations}</div>
            <div className="text-xl font-bold font-mono tabular-nums text-amber-400">
              {kpis.pendingDerogations}
            </div>
          </div>
          <div className="space-y-1">
            <div className="text-xs text-slate-400">{ui.kpiMcoAvailability}</div>
            <div className="text-xl font-bold font-mono tabular-nums text-emerald-400">
              {kpis.avgUptime}%
            </div>
          </div>
          <div className="space-y-1">
            <div className="text-xs text-slate-400">{ui.kpiAuditRemediation}</div>
            <div className="text-xl font-bold font-mono tabular-nums text-cyan-300">
              {kpis.closedAudits} / {kpis.totalAudits}
            </div>
          </div>
          <div className="space-y-1">
            <div className="text-xs text-slate-400">{ui.kpiGuidesPublished}</div>
            <div className="text-xl font-bold font-mono tabular-nums text-slate-100">
              {kpis.publishedGuides} / {kpis.totalGuides}
            </div>
          </div>
        </div>
      </header>

      {/* Primary Domain Tab Switcher + Search */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div
          className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg"
          role="tablist"
        >
          {(
            [
              { id: 'policy_controls', label: ui.tabs.policy_controls, icon: ClipboardCheck },
              { id: 'derogations', label: ui.tabs.derogations, icon: ShieldAlert },
              { id: 'mco_audits', label: ui.tabs.mco_audits, icon: Server },
              { id: 'guides_advisory', label: ui.tabs.guides_advisory, icon: BookOpen },
              { id: 'arch_teams_tools', label: ui.tabs.arch_teams_tools, icon: Layers },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setActiveTab(tab.id)}
                className={`px-3 py-2 rounded-md text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer ${
                  active
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        <div className="relative w-full lg:w-72 shrink-0">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder={ui.filters.searchPlaceholder}
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* TAB 1: Policy Application & Level-1 Periodic Controls */}
      {activeTab === 'policy_controls' && (
        <div className="space-y-6">
          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                {ui.sections.policyApplicationTitle}
              </h2>
              <p className="text-xs text-slate-400 mt-1">{ui.sections.policyApplicationDesc}</p>
            </div>

            <div className="divide-y divide-slate-800">
              {state.policies.map((pol) => (
                <div
                  key={pol.id}
                  className="py-4 first:pt-1 last:pb-1 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono">
                      <span className="text-cyan-400 font-semibold">{pol.code}</span>
                      <span aria-hidden="true">·</span>
                      <span>{pol.frameworkRef}</span>
                      <span aria-hidden="true">·</span>
                      <span>
                        {ui.labels.lastVerified}: {pol.lastVerified}
                      </span>
                    </div>
                    <h3 className="text-sm font-semibold text-slate-100">{pol.title[lang]}</h3>
                    <p className="text-xs text-slate-400">{pol.scope[lang]}</p>
                  </div>

                  <div className="flex flex-wrap items-center gap-4 shrink-0">
                    <div className="text-right font-mono tabular-nums">
                      <div className="text-sm font-bold text-slate-100">{pol.compliancePct}%</div>
                      <div
                        className={`text-xs font-medium ${
                          pol.enforced ? 'text-emerald-400' : 'text-amber-400'
                        }`}
                      >
                        {pol.enforced ? ui.statuses.enforced : ui.statuses.reviewNeeded}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleTogglePolicyEnforced(pol.id)}
                      className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-xs font-medium text-slate-200 whitespace-nowrap transition-colors cursor-pointer"
                    >
                      {ui.actions.verifyPolicy}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </section>

          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  {ui.sections.l1ControlsTitle}
                </h2>
                <p className="text-xs text-slate-400 mt-1">{ui.sections.l1ControlsDesc}</p>
              </div>

              <div className="inline-flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs">
                {(['all', 'weekly', 'monthly', 'quarterly'] as const).map((freq) => (
                  <button
                    key={freq}
                    type="button"
                    onClick={() => setFrequencyFilter(freq)}
                    className={`px-3 py-1.5 rounded-md whitespace-nowrap transition-colors cursor-pointer ${
                      frequencyFilter === freq
                        ? 'bg-slate-800 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-100'
                    }`}
                  >
                    {ui.filters[freq]}
                  </button>
                ))}
              </div>
            </div>

            {filteredControls.length === 0 ? (
              <div className="py-8 text-center space-y-2 border-t border-slate-800">
                <p className="text-xs text-slate-400">{ui.labels.noMatches}</p>
                <button
                  type="button"
                  onClick={() => {
                    setFrequencyFilter('all');
                    setSearchQuery('');
                  }}
                  className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-cyan-300 cursor-pointer"
                >
                  {ui.labels.resetFilters}
                </button>
              </div>
            ) : (
              <div className="divide-y divide-slate-800">
                {filteredControls.map((ctl) => (
                  <div
                    key={ctl.id}
                    className="py-4 first:pt-2 last:pb-1 flex flex-col xl:flex-row xl:items-center justify-between gap-4"
                  >
                    <div className="space-y-1.5 max-w-3xl">
                      <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                        <span className="text-cyan-400 font-semibold">{ctl.code}</span>
                        <span aria-hidden="true">·</span>
                        <span>{ui.filters[ctl.frequency]}</span>
                        <span aria-hidden="true">·</span>
                        <span>{ctl.owner[lang]}</span>
                        <span aria-hidden="true">·</span>
                        <span className="tabular-nums">{ctl.lastRunDate}</span>
                      </div>
                      <h3 className="text-sm font-semibold text-slate-100">{ctl.title[lang]}</h3>
                      <p className="text-xs text-slate-400">{ctl.description[lang]}</p>
                      <p className="text-xs text-slate-300">
                        <span className="text-slate-500">{ui.labels.evidence}: </span>
                        {ctl.evidenceSummary[lang]}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                      <span
                        className={`text-xs font-mono font-semibold mr-2 ${
                          ctl.status === 'compliant'
                            ? 'text-emerald-400'
                            : ctl.status === 'deviation'
                              ? 'text-rose-400'
                              : 'text-amber-400'
                        }`}
                      >
                        {ui.statuses[ctl.status]}
                      </span>
                      <button
                        type="button"
                        onClick={() => handleSetControlStatus(ctl.id, 'compliant')}
                        className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-emerald-800/80 text-emerald-300 text-xs font-medium whitespace-nowrap cursor-pointer transition-colors"
                      >
                        {ui.actions.markCompliant}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleSetControlStatus(ctl.id, 'deviation')}
                        className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-rose-800/80 text-rose-300 text-xs font-medium whitespace-nowrap cursor-pointer transition-colors"
                      >
                        {ui.actions.flagDeviation}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {/* TAB 2: Policy Waivers / Derogations */}
      {activeTab === 'derogations' && (
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                {ui.sections.derogationsTitle}
              </h2>
              <p className="text-xs text-slate-400 mt-1">{ui.sections.derogationsDesc}</p>
            </div>
            <button
              type="button"
              onClick={() => setShowNewDerogationForm((prev) => !prev)}
              className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap self-start sm:self-auto cursor-pointer transition-colors"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>{ui.actions.addDerogation}</span>
            </button>
          </div>

          {showNewDerogationForm && (
            <form
              onSubmit={handleCreateDerogation}
              className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-4"
            >
              <h3 className="text-sm font-semibold text-slate-100">
                {ui.sections.newDerogationTitle}
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <label className="space-y-1 text-xs">
                  <span className="text-slate-400">{ui.labels.newDerogationTitleLabel}</span>
                  <input
                    required
                    type="text"
                    value={newDerogTitle}
                    onChange={(e) => setNewDerogTitle(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-slate-400">{ui.labels.newDerogationClauseLabel}</span>
                  <input
                    type="text"
                    value={newDerogClause}
                    onChange={(e) => setNewDerogClause(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 font-mono"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-slate-400">{ui.labels.newDerogationRequesterLabel}</span>
                  <input
                    required
                    type="text"
                    value={newDerogRequester}
                    onChange={(e) => setNewDerogRequester(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                  />
                </label>
                <label className="space-y-1 text-xs md:col-span-2">
                  <span className="text-slate-400">{ui.labels.newDerogationJustificationLabel}</span>
                  <input
                    type="text"
                    value={newDerogJustification}
                    onChange={(e) => setNewDerogJustification(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-slate-400">{ui.labels.newDerogationExpiryLabel}</span>
                  <input
                    type="date"
                    value={newDerogExpiry}
                    onChange={(e) => setNewDerogExpiry(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 font-mono"
                  />
                </label>
                <label className="space-y-1 text-xs md:col-span-2">
                  <span className="text-slate-400">{ui.labels.newDerogationCompensatingLabel}</span>
                  <input
                    type="text"
                    value={newDerogCompensating}
                    onChange={(e) => setNewDerogCompensating(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-slate-400">{ui.labels.riskLevel}</span>
                  <select
                    value={newDerogRisk}
                    onChange={(e) => setNewDerogRisk(e.target.value as 'critical' | 'high' | 'medium')}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                  >
                    <option value="critical">{ui.statuses.critical}</option>
                    <option value="high">{ui.statuses.high}</option>
                    <option value="medium">{ui.statuses.medium}</option>
                  </select>
                </label>
              </div>
              <div className="flex items-center gap-2 pt-1">
                <button
                  type="submit"
                  className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold cursor-pointer"
                >
                  {ui.actions.submitDerogation}
                </button>
                <button
                  type="button"
                  onClick={() => setShowNewDerogationForm(false)}
                  className="px-3.5 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 text-xs cursor-pointer"
                >
                  {ui.actions.cancel}
                </button>
              </div>
            </form>
          )}

          <div className="divide-y divide-slate-800">
            {state.derogations.map((der) => (
              <div key={der.id} className="py-5 first:pt-1 last:pb-1 space-y-3">
                <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                      <span className="text-cyan-400 font-semibold">{der.reference}</span>
                      <span aria-hidden="true">·</span>
                      <span>
                        {ui.labels.policyClause}: {der.policyClause}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>
                        {ui.labels.riskLevel}:{' '}
                        <strong
                          className={
                            der.riskLevel === 'critical'
                              ? 'text-rose-400'
                              : der.riskLevel === 'high'
                                ? 'text-amber-400'
                                : 'text-cyan-300'
                          }
                        >
                          {ui.statuses[der.riskLevel]}
                        </strong>
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">
                        {ui.labels.expiryDate}: {der.expiryDate}
                      </span>
                    </div>
                    <h3 className="text-sm font-semibold text-slate-100">{der.title[lang]}</h3>
                  </div>

                  <div
                    className={`text-xs font-mono font-semibold shrink-0 ${
                      der.status === 'approved_conditions'
                        ? 'text-emerald-400'
                        : der.status === 'pending'
                          ? 'text-amber-400'
                          : 'text-rose-400'
                    }`}
                  >
                    {ui.statuses[der.status]}
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
                  <div>
                    <div className="text-slate-500">{ui.labels.requester}</div>
                    <div className="text-slate-200 mt-0.5">{der.requester[lang]}</div>
                  </div>
                  <div>
                    <div className="text-slate-500">{ui.labels.justification}</div>
                    <div className="text-slate-300 mt-0.5 leading-relaxed">
                      {der.businessJustification[lang]}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">{ui.labels.compensatingControls}</div>
                    <div className="text-slate-300 mt-0.5 leading-relaxed">
                      {der.compensatingControls[lang]}
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => handleSetDerogationStatus(der.id, 'approved_conditions')}
                    className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-emerald-800/80 text-emerald-300 text-xs font-medium whitespace-nowrap cursor-pointer transition-colors"
                  >
                    {ui.actions.approveWithConditions}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleSetDerogationStatus(der.id, 'rejected')}
                    className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-rose-800/80 text-rose-300 text-xs font-medium whitespace-nowrap cursor-pointer transition-colors"
                  >
                    {ui.actions.rejectDerogation}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleSetDerogationStatus(der.id, 'revoked')}
                    className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 text-xs font-medium whitespace-nowrap cursor-pointer transition-colors"
                  >
                    {ui.actions.revokeDerogation}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* TAB 3: Infrastructure MCO & Internal / External Audits */}
      {activeTab === 'mco_audits' && (
        <div className="space-y-6">
          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-slate-100">{ui.sections.mcoTitle}</h2>
              <p className="text-xs text-slate-400 mt-1">{ui.sections.mcoDesc}</p>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 font-mono">
                    <th className="py-2.5 pr-4 font-medium">Asset / Stack</th>
                    <th className="py-2.5 pr-4 font-medium">{ui.labels.environment}</th>
                    <th className="py-2.5 pr-4 font-medium text-right">{ui.labels.uptime}</th>
                    <th className="py-2.5 pr-4 font-medium">{ui.labels.sla}</th>
                    <th className="py-2.5 text-right">{ui.actions.advanceTicket}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {state.mcoItems.map((item) => (
                    <tr key={item.id} className="hover:bg-slate-950/60 transition-colors">
                      <td className="py-3.5 pr-4 align-top">
                        <div className="font-mono font-semibold text-slate-100">
                          {item.assetName}
                        </div>
                        <div className="text-slate-400 font-mono text-[11px] mt-0.5">
                          {item.vendorStack}
                        </div>
                      </td>
                      <td className="py-3.5 pr-4 align-top max-w-md">
                        <div className="text-[11px] font-mono text-cyan-400">
                          {ui.statuses[item.activityType]}
                        </div>
                        <div className="text-slate-200 mt-0.5 leading-snug">
                          {item.activeTicketTitle[lang]}
                        </div>
                      </td>
                      <td className="py-3.5 pr-4 align-top text-right font-mono tabular-nums text-emerald-400 font-semibold">
                        {item.uptimePct.toFixed(2)}%
                      </td>
                      <td className="py-3.5 pr-4 align-top font-mono text-slate-300 whitespace-nowrap">
                        <div>{item.slaTarget}</div>
                        <div
                          className={`mt-0.5 font-semibold ${
                            item.ticketStatus === 'resolved'
                              ? 'text-emerald-400'
                              : item.ticketStatus === 'in_progress'
                                ? 'text-amber-400'
                                : 'text-rose-400'
                          }`}
                        >
                          {ui.statuses[item.ticketStatus]}
                        </div>
                      </td>
                      <td className="py-3.5 align-top text-right">
                        <button
                          type="button"
                          onClick={() => handleAdvanceMcoTicket(item.id)}
                          className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-200 text-xs font-medium whitespace-nowrap cursor-pointer transition-colors"
                        >
                          {ui.actions.advanceTicket}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  {ui.sections.auditsTitle}
                </h2>
                <p className="text-xs text-slate-400 mt-1">{ui.sections.auditsDesc}</p>
              </div>
              <div className="inline-flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs">
                {(['all', 'internal', 'external'] as const).map((kind) => (
                  <button
                    key={kind}
                    type="button"
                    onClick={() => setAuditTypeFilter(kind)}
                    className={`px-3 py-1.5 rounded-md whitespace-nowrap transition-colors cursor-pointer ${
                      auditTypeFilter === kind
                        ? 'bg-slate-800 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-100'
                    }`}
                  >
                    {ui.filters[kind]}
                  </button>
                ))}
              </div>
            </div>

            {filteredAudits.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-400 border-t border-slate-800">
                {ui.labels.noMatches}
              </div>
            ) : (
              <div className="divide-y divide-slate-800">
                {filteredAudits.map((aud) => (
                  <div
                    key={aud.id}
                    className="py-4 first:pt-2 last:pb-1 flex flex-col xl:flex-row xl:items-center justify-between gap-4"
                  >
                    <div className="space-y-1.5 max-w-3xl">
                      <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                        <span className="text-cyan-400 font-semibold">{aud.auditCode}</span>
                        <span aria-hidden="true">·</span>
                        <span>{ui.filters[aud.auditType]}</span>
                        <span aria-hidden="true">·</span>
                        <span>{aud.framework}</span>
                        <span aria-hidden="true">·</span>
                        <span
                          className={
                            aud.severity === 'critical'
                              ? 'text-rose-400 font-semibold'
                              : aud.severity === 'high'
                                ? 'text-amber-400 font-semibold'
                                : 'text-cyan-300'
                          }
                        >
                          {ui.statuses[aud.severity]}
                        </span>
                      </div>
                      <h3 className="text-sm font-semibold text-slate-100">
                        {aud.auditorBody[lang]}
                      </h3>
                      <p className="text-xs text-slate-300 leading-relaxed">
                        {aud.recommendation[lang]}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-4 shrink-0">
                      <div className="text-right font-mono tabular-nums text-xs">
                        <div className="text-slate-100 font-semibold">
                          {aud.progressPct}% · {ui.statuses[aud.status]}
                        </div>
                        <div className="text-slate-400 mt-0.5">
                          {ui.labels.dueDate}: {aud.dueDate}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleAdvanceAudit(aud.id)}
                        className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-xs font-medium text-cyan-300 whitespace-nowrap cursor-pointer transition-colors"
                      >
                        {ui.actions.advanceRemediation}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {/* TAB 4: Guides & Standards, Referent / Innovation Proposals & Tech Watch */}
      {activeTab === 'guides_advisory' && (
        <div className="space-y-6">
          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-slate-100">{ui.sections.guidesTitle}</h2>
              <p className="text-xs text-slate-400 mt-1">{ui.sections.guidesDesc}</p>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {state.guides.map((guide) => (
                <article
                  key={guide.id}
                  className="p-4 rounded-xl bg-slate-950 border border-slate-800 flex flex-col justify-between gap-4"
                >
                  <div className="space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-400">
                      <span className="text-cyan-400 font-semibold">
                        {guide.docCode} · {guide.version}
                      </span>
                      <span className="text-emerald-400">
                        {guide.published ? ui.statuses.published : ui.statuses.draft}
                      </span>
                    </div>
                    <h3 className="text-sm font-semibold text-slate-100">{guide.title[lang]}</h3>
                    <p className="text-xs text-slate-400 leading-relaxed">{guide.summary[lang]}</p>
                    <ul className="space-y-1.5 pt-2 border-t border-slate-800/80 text-xs text-slate-300 list-disc pl-4">
                      {guide.keyClauses[lang].map((clause, idx) => (
                        <li key={idx} className="leading-snug">
                          {clause}
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-slate-800 text-xs">
                    <span className="text-slate-500 font-mono">{guide.reviewCycle[lang]}</span>
                    <button
                      type="button"
                      onClick={() => handleCopyGuide(guide)}
                      className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
                    >
                      {copiedGuideId === guide.id ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                          <span>{ui.actions.copied}</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          <span>{ui.actions.copyStandard}</span>
                        </>
                      )}
                    </button>
                  </div>
                </article>
              ))}
            </div>
          </section>

          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex items-center gap-2">
              <Lightbulb className="w-4 h-4 text-amber-400 shrink-0" />
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  {ui.sections.referentInnovationTitle}
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  {ui.sections.referentInnovationDesc}
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {state.innovations.map((inn) => (
                <div
                  key={inn.id}
                  className="p-4 rounded-xl bg-slate-950 border border-slate-800 flex flex-col justify-between gap-4"
                >
                  <div className="space-y-3">
                    <div className="flex items-center justify-between gap-2 text-xs font-mono">
                      <span className="text-cyan-400">{inn.domain[lang]}</span>
                      <span className={inn.endorsed ? 'text-emerald-400 font-semibold' : 'text-amber-400'}>
                        {inn.endorsed ? ui.statuses.endorsed : ui.statuses.proposed}
                      </span>
                    </div>
                    <h3 className="text-sm font-semibold text-slate-100">{inn.title[lang]}</h3>
                    <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs pt-2 border-t border-slate-800">
                      <div>
                        <dt className="text-slate-500">{ui.labels.securityGain}</dt>
                        <dd className="text-slate-200 mt-0.5">{inn.securityGain[lang]}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">{ui.labels.qualityGain}</dt>
                        <dd className="text-slate-200 mt-0.5">{inn.qualityGain[lang]}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">{ui.labels.performanceGain}</dt>
                        <dd className="text-cyan-300 mt-0.5">{inn.performanceGain[lang]}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">{ui.labels.opexImpact}</dt>
                        <dd className="text-emerald-300 mt-0.5">{inn.opexImpact[lang]}</dd>
                      </div>
                    </dl>
                  </div>

                  <div className="pt-3 border-t border-slate-800 flex justify-end">
                    <button
                      type="button"
                      onClick={() => handleToggleInnovationEndorse(inn.id)}
                      className="px-3.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 cursor-pointer transition-colors"
                    >
                      {ui.actions.toggleEndorse}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </section>

          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex items-center gap-2">
              <Radar className="w-4 h-4 text-cyan-400 shrink-0" />
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  {ui.sections.techWatchTitle}
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">{ui.sections.techWatchDesc}</p>
              </div>
            </div>

            <div className="divide-y divide-slate-800">
              {state.techWatch.map((tw) => (
                <div
                  key={tw.id}
                  className="py-4 first:pt-1 last:pb-1 flex flex-col xl:flex-row xl:items-center justify-between gap-4"
                >
                  <div className="space-y-1 max-w-3xl">
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                      <span className="text-cyan-400">{tw.category[lang]}</span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">{tw.updatedDate}</span>
                    </div>
                    <h3 className="text-sm font-semibold text-slate-100">{tw.topic[lang]}</h3>
                    <p className="text-xs text-slate-400">{tw.assessment[lang]}</p>
                    <p className="text-xs text-slate-200">{tw.recommendation[lang]}</p>
                  </div>

                  <div className="flex items-center gap-3 shrink-0">
                    <span
                      className={`text-xs font-mono font-semibold ${
                        tw.adoption === 'adopt'
                          ? 'text-emerald-400'
                          : tw.adoption === 'pilot'
                            ? 'text-cyan-300'
                            : 'text-amber-400'
                      }`}
                    >
                      {ui.statuses[tw.adoption]}
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCycleTechWatch(tw.id)}
                      className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-xs font-medium text-slate-200 whitespace-nowrap cursor-pointer transition-colors"
                    >
                      {ui.actions.cycleAdoption}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {/* TAB 5: Technical Architectures, Team Leadership & Tools Environment */}
      {activeTab === 'arch_teams_tools' && (
        <div className="space-y-6">
          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  {ui.sections.architectureTitle}
                </h2>
                <p className="text-xs text-slate-400 mt-1">{ui.sections.architectureDesc}</p>
              </div>
              {onNavigateTab && (
                <button
                  type="button"
                  onClick={() => onNavigateTab('architecture')}
                  className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-cyan-800/80 text-cyan-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap self-start sm:self-auto cursor-pointer transition-colors"
                >
                  <span>{ui.actions.openModule}</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            <div className="divide-y divide-slate-800">
              {state.architectures.map((arc) => (
                <div
                  key={arc.id}
                  className="py-4 first:pt-1 last:pb-1 flex flex-col xl:flex-row xl:items-center justify-between gap-4"
                >
                  <div className="space-y-1 max-w-3xl">
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                      <span className="text-cyan-400 font-semibold">{arc.code}</span>
                      <span aria-hidden="true">·</span>
                      <span>{arc.stack}</span>
                    </div>
                    <h3 className="text-sm font-semibold text-slate-100">{arc.title[lang]}</h3>
                    <p className="text-xs text-slate-400">
                      <span className="text-slate-500">{ui.labels.referentScope}: </span>
                      {arc.referentRole[lang]}
                    </p>
                    <p className="text-xs text-slate-300">
                      <span className="text-slate-500">{ui.labels.deliverable}: </span>
                      {arc.deliverable[lang]}
                    </p>
                  </div>

                  <div className="flex items-center gap-3 shrink-0">
                    <span className="font-mono text-xs font-bold text-emerald-400 uppercase">
                      {arc.stage}
                    </span>
                    <button
                      type="button"
                      onClick={() => handleAdvanceArchitectureStage(arc.id)}
                      className="px-3.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-xs font-medium text-slate-200 whitespace-nowrap cursor-pointer transition-colors"
                    >
                      {ui.actions.advanceStage}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </section>

          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex items-center gap-2">
              <Users className="w-4 h-4 text-cyan-400 shrink-0" />
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  {ui.sections.teamLeadershipTitle}
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">{ui.sections.teamLeadershipDesc}</p>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              {state.teams.map((tm) => {
                const pct = Math.round((tm.completedTasks / Math.max(1, tm.totalTasks)) * 100);
                return (
                  <div
                    key={tm.id}
                    className="p-4 rounded-xl bg-slate-950 border border-slate-800 flex flex-col justify-between gap-4"
                  >
                    <div className="space-y-2">
                      <div className="flex items-center justify-between text-xs font-mono text-slate-400 tabular-nums">
                        <span>
                          {tm.membersCount} {ui.labels.members}
                        </span>
                        <span className="text-emerald-400 font-semibold">
                          {ui.labels.slaHealth}: {tm.slaHealthPct}%
                        </span>
                      </div>
                      <h3 className="text-sm font-semibold text-slate-100">{tm.teamName[lang]}</h3>
                      <p className="text-xs text-slate-400">{tm.leadScope[lang]}</p>
                      <p className="text-xs text-slate-200 pt-2 border-t border-slate-800/80">
                        {tm.activeObjective[lang]}
                      </p>
                    </div>

                    <div className="space-y-2.5 pt-2 border-t border-slate-800">
                      <div className="flex items-center justify-between text-xs font-mono tabular-nums text-slate-400">
                        <span>{ui.labels.sprintProgress}</span>
                        <span className="text-slate-100">
                          {tm.completedTasks} / {tm.totalTasks} ({pct}%)
                        </span>
                      </div>
                      <div className="h-1.5 rounded-full bg-slate-800 overflow-hidden">
                        <div
                          className="h-full bg-cyan-400 transition-all duration-200"
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                      <button
                        type="button"
                        onClick={() => handleCompleteTeamDeliverable(tm.id)}
                        className="w-full px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 cursor-pointer transition-colors"
                      >
                        {ui.actions.completeMilestone}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <Wrench className="w-4 h-4 text-emerald-400 shrink-0" />
                <div>
                  <h2 className="text-base font-semibold text-slate-100">
                    {ui.sections.toolsEnvTitle}
                  </h2>
                  <p className="text-xs text-slate-400 mt-0.5">{ui.sections.toolsEnvDesc}</p>
                </div>
              </div>

              <div className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs">
                {(
                  [
                    { id: 'all', label: ui.filters.all },
                    { id: 'firewall', label: ui.filters.firewall },
                    { id: 'load_balancing', label: ui.filters.loadBalancing },
                    { id: 'datacenter_lan', label: ui.filters.datacenterLan },
                    { id: 'governance_ops', label: ui.filters.governanceOps },
                  ] as const
                ).map((dom) => (
                  <button
                    key={dom.id}
                    type="button"
                    onClick={() => setToolDomainFilter(dom.id)}
                    className={`px-3 py-1.5 rounded-md whitespace-nowrap transition-colors cursor-pointer ${
                      toolDomainFilter === dom.id
                        ? 'bg-slate-800 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-100'
                    }`}
                  >
                    {dom.label}
                  </button>
                ))}
              </div>
            </div>

            {filteredTools.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-400 border-t border-slate-800">
                {ui.labels.noMatches}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400 font-mono">
                      <th className="py-2.5 pr-4 font-medium">Stack</th>
                      <th className="py-2.5 pr-4 font-medium">{ui.labels.proficiency}</th>
                      <th className="py-2.5 pr-4 font-medium">{ui.labels.referentScope}</th>
                      <th className="py-2.5 font-medium">{ui.labels.environment}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {filteredTools.map((tool) => (
                      <tr key={tool.id} className="hover:bg-slate-950/60 transition-colors">
                        <td className="py-3 pr-4 font-mono font-semibold text-slate-100 whitespace-nowrap">
                          {tool.name}
                        </td>
                        <td className="py-3 pr-4 font-mono whitespace-nowrap">
                          <span
                            className={
                              tool.proficiency === 'expert'
                                ? 'text-emerald-400 font-semibold'
                                : tool.proficiency === 'practitioner'
                                  ? 'text-cyan-300'
                                  : 'text-amber-300'
                            }
                          >
                            {ui.statuses[tool.proficiency]}
                          </span>
                        </td>
                        <td className="py-3 pr-4 text-slate-200">{tool.operationalRole[lang]}</td>
                        <td className="py-3 text-slate-400">{tool.environmentScope[lang]}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
};
