import React, { useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Layers,
  Search,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import {
  ComplianceFrameworkId,
  ConnectorLifecycleState,
  IntegrationCategory,
  REGULATORY_FRAMEWORKS,
  SOVEREIGN_COMPLIANCE_INTEGRATIONS,
  SovereignComplianceIntegration,
} from '../data/sovereignComplianceIntegrations';

interface SovereignComplianceEcosystemMatrixProps {
  onStatusFeedback?: (message: string) => void;
}

type FrameworkFilter = 'all' | ComplianceFrameworkId;
type CategoryFilter = 'all' | IntegrationCategory;

const FRAMEWORK_LABELS: Record<ComplianceFrameworkId, string> = {
  secnumcloud: 'SecNumCloud 3.2',
  lpm: 'LPM / OIV',
  nis2: 'NIS2 / ReCyF',
};

const CATEGORY_FILTERS: { id: CategoryFilter; label: string }[] = [
  { id: 'all', label: 'All Layers' },
  { id: 'iaas_paas', label: 'Sovereign IaaS / PaaS' },
  { id: 'saas_crisis', label: 'Sovereign SaaS / Crisis' },
  { id: 'pdis_pris_soc', label: 'ANSSI PDIS / PRIS / SOC' },
  { id: 'cyber_product', label: 'EDR / NDR / FW / PAM / Crypto' },
  { id: 'csirt_reporting', label: 'ANSSI / CERT-FR Reporting' },
];

const buildInitialConnectorStates = (): Record<string, ConnectorLifecycleState> => {
  const states: Record<string, ConnectorLifecycleState> = {};
  for (const item of SOVEREIGN_COMPLIANCE_INTEGRATIONS) {
    states[item.id] = item.defaultState;
  }
  return states;
};

export const SovereignComplianceEcosystemMatrix: React.FC<
  SovereignComplianceEcosystemMatrixProps
> = ({ onStatusFeedback }) => {
  const [frameworkFilter, setFrameworkFilter] = useState<FrameworkFilter>('all');
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [connectorStates, setConnectorStates] = useState<Record<string, ConnectorLifecycleState>>(
    buildInitialConnectorStates
  );
  const [selectedIntegrationId, setSelectedIntegrationId] = useState<string>(
    SOVEREIGN_COMPLIANCE_INTEGRATIONS[0].id
  );
  const [copiedSnippetId, setCopiedSnippetId] = useState<string | null>(null);

  const filteredIntegrations = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return SOVEREIGN_COMPLIANCE_INTEGRATIONS.filter((item) => {
      if (frameworkFilter !== 'all' && !item.frameworks.includes(frameworkFilter)) {
        return false;
      }
      if (categoryFilter !== 'all' && item.category !== categoryFilter) {
        return false;
      }
      if (!q) return true;
      const haystack = [
        item.providerName,
        item.qualifiedServiceScope,
        item.anssiQualificationOrVisa,
        item.lpmOivApplicability,
        item.nis2RecyfAlignment,
        item.integrationProtocol,
        item.categoryLabel,
        item.secNumCloudStatus,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [frameworkFilter, categoryFilter, searchQuery]);

  const selectedIntegration: SovereignComplianceIntegration = useMemo(() => {
    return (
      SOVEREIGN_COMPLIANCE_INTEGRATIONS.find((i) => i.id === selectedIntegrationId) ||
      SOVEREIGN_COMPLIANCE_INTEGRATIONS[0]
    );
  }, [selectedIntegrationId]);

  const frameworkStats = useMemo(() => {
    return REGULATORY_FRAMEWORKS.map((fw) => {
      const matching = SOVEREIGN_COMPLIANCE_INTEGRATIONS.filter((item) =>
        item.frameworks.includes(fw.id)
      );
      const connectedCount = matching.filter(
        (item) => connectorStates[item.id] === 'connected'
      ).length;
      const stagedCount = matching.filter((item) => connectorStates[item.id] === 'staged').length;
      return {
        ...fw,
        totalCount: matching.length,
        connectedCount,
        stagedCount,
        coveragePct: Math.round(((connectedCount + stagedCount) / Math.max(1, matching.length)) * 100),
      };
    });
  }, [connectorStates]);

  const totalConnected = useMemo(
    () =>
      Object.values(connectorStates).filter((state) => state === 'connected').length,
    [connectorStates]
  );

  const totalStaged = useMemo(
    () => Object.values(connectorStates).filter((state) => state === 'staged').length,
    [connectorStates]
  );

  const handleTransitionConnector = (
    item: SovereignComplianceIntegration,
    nextState: ConnectorLifecycleState
  ) => {
    setConnectorStates((prev) => ({
      ...prev,
      [item.id]: nextState,
    }));
    const verb =
      nextState === 'connected'
        ? 'Activated live telemetry connector for'
        : nextState === 'staged'
          ? 'Staged compliance integration blueprint for'
          : 'Returned connector to catalog for';
    onStatusFeedback?.(`${verb} ${item.providerName} (${item.anssiQualificationOrVisa}).`);
  };

  const handleCopySnippet = (item: SovereignComplianceIntegration) => {
    navigator.clipboard.writeText(item.connectorConfigSnippet);
    setCopiedSnippetId(item.id);
    setTimeout(() => setCopiedSnippetId(null), 1800);
  };

  const handleExportBlueprint = () => {
    const manifest = {
      title: 'AegisCore XDR — SecNumCloud 3.2, LPM (OIV) & NIS2 Sovereign Integration Blueprint',
      generatedAtUtc: new Date().toISOString(),
      regulatorySummary: frameworkStats.map((fw) => ({
        framework: fw.name,
        legalBasis: fw.legalBasis,
        connected: fw.connectedCount,
        staged: fw.stagedCount,
        catalogTotal: fw.totalCount,
      })),
      activeAndStagedConnectors: SOVEREIGN_COMPLIANCE_INTEGRATIONS.filter(
        (item) => connectorStates[item.id] !== 'available'
      ).map((item) => ({
        id: item.id,
        providerName: item.providerName,
        state: connectorStates[item.id],
        qualifiedServiceScope: item.qualifiedServiceScope,
        secNumCloudStatus: item.secNumCloudStatus,
        anssiQualificationOrVisa: item.anssiQualificationOrVisa,
        lpmOivApplicability: item.lpmOivApplicability,
        nis2RecyfAlignment: item.nis2RecyfAlignment,
        integrationProtocol: item.integrationProtocol,
      })),
      fullCatalogCount: SOVEREIGN_COMPLIANCE_INTEGRATIONS.length,
    };

    const blob = new Blob([JSON.stringify(manifest, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `AegisCore-SecNumCloud-LPM-NIS2-Blueprint-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    onStatusFeedback?.(
      `Exported SecNumCloud 3.2 / LPM / NIS2 integration blueprint (${totalConnected} connected, ${totalStaged} staged).`
    );
  };

  const selectedState = connectorStates[selectedIntegration.id];

  return (
    <div className="space-y-5">
      {/* Header & Blueprint Export */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">ANSSI Official Registry &amp; French Cyber Ecosystem</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-emerald-400 font-semibold">
              {totalConnected} Connected
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-amber-300 font-semibold">{totalStaged} Staged</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              {SOVEREIGN_COMPLIANCE_INTEGRATIONS.length} Verified Targets
            </span>
          </div>
          <h3 className="text-sm sm:text-base font-bold text-slate-100">
            SecNumCloud 3.2, LPM (OIV) &amp; NIS2 Compliant Integration Matrix
          </h3>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            Researched catalog of ANSSI SecNumCloud 3.2 qualified cloud providers (service-specific scopes), LPM OIV qualified PDIS/PRIS SOC partners, ANSSI Visa de Sécurité products, and the NIS2 ReCyF / MonEspaceNIS2 CERT-FR reporting pathway.
          </p>
        </div>

        <button
          type="button"
          onClick={handleExportBlueprint}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Download className="w-3.5 h-3.5 text-cyan-400" />
          <span>Export Integration Blueprint (.json)</span>
        </button>
      </div>

      {/* 3-Column Regulatory Framework Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        {frameworkStats.map((fw) => {
          const isActive = frameworkFilter === fw.id;
          return (
            <button
              key={fw.id}
              type="button"
              onClick={() =>
                setFrameworkFilter((prev) => (prev === fw.id ? 'all' : fw.id))
              }
              className={`text-left rounded-lg border p-4 transition-colors cursor-pointer space-y-2.5 ${
                isActive
                  ? 'bg-slate-950 border-cyan-500/80'
                  : 'bg-slate-950/70 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-xs font-bold text-slate-100">{fw.name}</div>
                  <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                    {fw.authority} · {fw.legalBasis}
                  </div>
                </div>
                <span className="text-xs font-mono font-bold text-cyan-300 tabular-nums shrink-0">
                  {fw.connectedCount + fw.stagedCount}/{fw.totalCount}
                </span>
              </div>

              <ul className="space-y-1 text-[11px] text-slate-300 leading-relaxed">
                {fw.keyRequirements.map((req, idx) => (
                  <li key={idx} className="flex items-start gap-1.5">
                    <span className="text-cyan-500 shrink-0" aria-hidden="true">
                      –
                    </span>
                    <span>{req}</span>
                  </li>
                ))}
              </ul>

              <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] font-mono tabular-nums">
                <span className="text-emerald-400">
                  {fw.connectedCount} Live · {fw.stagedCount} Staged
                </span>
                <span className="text-slate-400">
                  {isActive ? 'Filtered (Click to clear)' : 'Click to filter'}
                </span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Interactive Filter Toolbar */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 bg-slate-950 border border-slate-800 rounded-lg p-3">
        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
          {(
            [
              { id: 'all' as const, label: `All Frameworks (${SOVEREIGN_COMPLIANCE_INTEGRATIONS.length})` },
              { id: 'secnumcloud' as const, label: 'SecNumCloud 3.2' },
              { id: 'lpm' as const, label: 'LPM / OIV' },
              { id: 'nis2' as const, label: 'NIS2 / ReCyF' },
            ]
          ).map((fwBtn) => (
            <button
              key={fwBtn.id}
              type="button"
              onClick={() => setFrameworkFilter(fwBtn.id)}
              className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                frameworkFilter === fwBtn.id
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-800 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              {fwBtn.label}
            </button>
          ))}
        </div>

        <div className="relative w-full xl:w-72">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search provider, visa, OAPI, PDIS..."
            aria-label="Search sovereign compliance integrations"
            className="w-full pl-8 pr-3 py-1.5 rounded-md bg-slate-900 border border-slate-700 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Category Filter Strip */}
      <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
        <span className="text-slate-500 inline-flex items-center gap-1 mr-1">
          <Layers className="w-3.5 h-3.5" />
          <span>Layer:</span>
        </span>
        {CATEGORY_FILTERS.map((cat) => (
          <button
            key={cat.id}
            type="button"
            onClick={() => setCategoryFilter(cat.id)}
            className={`px-2.5 py-1 rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
              categoryFilter === cat.id
                ? 'bg-slate-800 border-slate-600 text-slate-100 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            {cat.label}
          </button>
        ))}
      </div>

      {/* Main Split: Compliance Catalog Table (Left) + Integration Inspector (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Table */}
        <div className="xl:col-span-7 overflow-x-auto border border-slate-800 rounded-lg bg-slate-950">
          {filteredIntegrations.length === 0 ? (
            <div className="p-8 text-center space-y-2">
              <div className="text-sm font-semibold text-slate-300">
                No matching compliance integrations
              </div>
              <p className="text-xs text-slate-500">
                Adjust your framework, layer, or search filter to view qualified providers.
              </p>
              <button
                type="button"
                onClick={() => {
                  setFrameworkFilter('all');
                  setCategoryFilter('all');
                  setSearchQuery('');
                }}
                className="px-3 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-cyan-300 cursor-pointer"
              >
                Reset Filters
              </button>
            </div>
          ) : (
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/80 text-[11px] font-mono text-slate-400">
                  <th className="py-2.5 px-3 font-semibold">Provider &amp; Qualified Scope</th>
                  <th className="py-2.5 px-2 font-semibold">Frameworks &amp; Visa</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Connector State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-xs">
                {filteredIntegrations.map((item) => {
                  const state = connectorStates[item.id];
                  const isSelected = item.id === selectedIntegration.id;
                  const stateTextClass =
                    state === 'connected'
                      ? 'text-emerald-400'
                      : state === 'staged'
                        ? 'text-amber-300'
                        : 'text-slate-400';
                  const stateLabel =
                    state === 'connected'
                      ? 'Connected'
                      : state === 'staged'
                        ? 'Staged'
                        : 'Available';

                  return (
                    <tr
                      key={item.id}
                      onClick={() => setSelectedIntegrationId(item.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-cyan-950/30' : 'hover:bg-slate-900/60'
                      }`}
                    >
                      <td className="py-2.5 px-3 align-top">
                        <div className="font-semibold text-slate-100">{item.providerName}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5 leading-snug">
                          {item.qualifiedServiceScope}
                        </div>
                        <div className="text-[10.5px] font-mono text-slate-500 mt-1">
                          {item.categoryLabel}
                          {item.secNumCloudStatus !== 'N/A (Cyber / Regulatory)' && (
                            <>
                              <span className="mx-1.5" aria-hidden="true">
                                ·
                              </span>
                              <span
                                className={
                                  item.secNumCloudStatus.startsWith('Qualified')
                                    ? 'text-emerald-400'
                                    : item.secNumCloudStatus.startsWith('In Progress')
                                      ? 'text-amber-300'
                                      : 'text-cyan-400'
                                }
                              >
                                SecNumCloud: {item.secNumCloudStatus}
                              </span>
                            </>
                          )}
                        </div>
                      </td>

                      <td className="py-2.5 px-2 align-top">
                        <div className="text-[11px] font-mono text-cyan-300">
                          {item.frameworks.map((f) => FRAMEWORK_LABELS[f]).join(' · ')}
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5 leading-snug">
                          {item.anssiQualificationOrVisa}
                        </div>
                      </td>

                      <td className="py-2.5 px-3 align-top text-right whitespace-nowrap">
                        <div className={`text-[11px] font-mono font-semibold ${stateTextClass}`}>
                          {stateLabel}
                        </div>
                        <div className="mt-1.5 flex items-center justify-end gap-1.5 font-mono text-[10.5px]">
                          {state === 'available' && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleTransitionConnector(item, 'staged');
                              }}
                              className="px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 cursor-pointer"
                            >
                              Stage
                            </button>
                          )}
                          {state === 'staged' && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleTransitionConnector(item, 'connected');
                              }}
                              className="px-2 py-0.5 rounded bg-emerald-950 hover:bg-emerald-900 border border-emerald-700 text-emerald-300 font-semibold cursor-pointer"
                            >
                              Activate
                            </button>
                          )}
                          {state === 'connected' && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedIntegrationId(item.id);
                              }}
                              className="text-slate-400 hover:text-cyan-300 cursor-pointer"
                            >
                              Inspect
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        {/* Right: Detailed Integration Specification Inspector */}
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-4">
          <div className="flex items-start justify-between gap-3 border-b border-slate-800 pb-3">
            <div className="space-y-1">
              <div className="text-[11px] font-mono text-cyan-400">
                {selectedIntegration.categoryLabel} ·{' '}
                {selectedIntegration.frameworks.map((f) => FRAMEWORK_LABELS[f]).join(' / ')}
              </div>
              <h4 className="text-sm font-bold text-slate-100">
                {selectedIntegration.providerName}
              </h4>
              <div className="text-xs text-slate-400">
                {selectedIntegration.qualifiedServiceScope}
              </div>
            </div>

            <a
              href={selectedIntegration.officialReferenceUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="text-[11px] font-mono text-slate-400 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap shrink-0"
            >
              <span>{selectedIntegration.officialReferenceLabel}</span>
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>

          {/* Lifecycle Action Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-900 border border-slate-800 rounded-lg p-3 text-xs font-mono">
            <div className="flex items-center gap-2">
              <ShieldCheck
                className={`w-4 h-4 shrink-0 ${
                  selectedState === 'connected'
                    ? 'text-emerald-400'
                    : selectedState === 'staged'
                      ? 'text-amber-400'
                      : 'text-slate-500'
                }`}
              />
              <span className="text-slate-300">
                Status:{' '}
                <strong
                  className={
                    selectedState === 'connected'
                      ? 'text-emerald-400'
                      : selectedState === 'staged'
                        ? 'text-amber-300'
                        : 'text-slate-200'
                  }
                >
                  {selectedState === 'connected'
                    ? 'Connected (Live)'
                    : selectedState === 'staged'
                      ? 'Staged for Deployment'
                      : 'Catalog Available'}
                </strong>
              </span>
            </div>

            <div className="flex items-center gap-1.5">
              {selectedState !== 'connected' && (
                <button
                  type="button"
                  onClick={() => handleTransitionConnector(selectedIntegration, 'connected')}
                  className="px-2.5 py-1 rounded bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold transition-colors cursor-pointer"
                >
                  Activate Connector
                </button>
              )}
              {selectedState === 'available' && (
                <button
                  type="button"
                  onClick={() => handleTransitionConnector(selectedIntegration, 'staged')}
                  className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors cursor-pointer"
                >
                  Stage Only
                </button>
              )}
              {selectedState !== 'available' && (
                <button
                  type="button"
                  onClick={() => handleTransitionConnector(selectedIntegration, 'available')}
                  className="px-2.5 py-1 rounded bg-slate-950 hover:bg-slate-800 text-slate-400 hover:text-slate-200 border border-slate-700 transition-colors cursor-pointer"
                >
                  Disconnect
                </button>
              )}
            </div>
          </div>

          {/* Structured Compliance Mapping */}
          <dl className="space-y-2.5 text-xs">
            <div className="border-b border-slate-800/70 pb-2">
              <dt className="text-[11px] font-mono text-slate-500">ANSSI Qualification / Visa</dt>
              <dd className="text-emerald-400 font-semibold mt-0.5">
                {selectedIntegration.anssiQualificationOrVisa}
              </dd>
            </div>

            <div className="border-b border-slate-800/70 pb-2">
              <dt className="text-[11px] font-mono text-slate-500">
                LPM (Military Programming Law · OIV) Applicability
              </dt>
              <dd className="text-slate-200 mt-0.5">{selectedIntegration.lpmOivApplicability}</dd>
            </div>

            <div className="border-b border-slate-800/70 pb-2">
              <dt className="text-[11px] font-mono text-slate-500">
                NIS2 Directive &amp; ANSSI ReCyF Mapping
              </dt>
              <dd className="text-slate-200 mt-0.5">{selectedIntegration.nis2RecyfAlignment}</dd>
            </div>

            <div className="border-b border-slate-800/70 pb-2">
              <dt className="text-[11px] font-mono text-slate-500">Jurisdiction &amp; Sovereignty</dt>
              <dd className="text-slate-300 mt-0.5">
                {selectedIntegration.jurisdictionAndOwnership}
              </dd>
            </div>

            <div className="border-b border-slate-800/70 pb-2">
              <dt className="text-[11px] font-mono text-slate-500">
                Integration Protocol &amp; Ingested Telemetry
              </dt>
              <dd className="font-mono text-[11px] text-cyan-300 mt-0.5">
                {selectedIntegration.integrationProtocol}
              </dd>
              <dd className="text-slate-400 mt-1">{selectedIntegration.telemetryIngested}</dd>
            </div>

            <div>
              <dt className="text-[11px] font-mono text-slate-500">Architecture &amp; Scope Guidance</dt>
              <dd className="text-slate-300 mt-0.5 leading-relaxed">
                {selectedIntegration.architectureNote}
              </dd>
            </div>
          </dl>

          {/* Connector Manifest Snippet */}
          <div className="space-y-1.5 pt-1">
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span className="text-slate-400 inline-flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                <span>AegisCore Connector Manifest</span>
              </span>
              <button
                type="button"
                onClick={() => handleCopySnippet(selectedIntegration)}
                className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                {copiedSnippetId === selectedIntegration.id ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-400">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy Config</span>
                  </>
                )}
              </button>
            </div>
            <pre className="bg-slate-900 border border-slate-800 rounded-lg p-3 text-[11px] font-mono text-cyan-200 overflow-x-auto leading-relaxed">
              {selectedIntegration.connectorConfigSnippet}
            </pre>
          </div>

          <div className="text-[11px] text-slate-500 leading-relaxed flex items-start gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-slate-500 shrink-0 mt-0.5" />
            <span>
              SecNumCloud 3.2 qualifications are strictly service-specific and do not automatically inherit to upper application layers; verify exact scope against the monthly ANSSI catalog on cyber.gouv.fr.
            </span>
          </div>
        </div>
      </div>
    </div>
  );
};
