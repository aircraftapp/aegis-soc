import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Building2,
  CheckCircle2,
  Download,
  Layers,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import {
  deterministicSha256Hex,
  INSTITUTION_SCOPE_LABELS,
  type FinancialInstitutionScope,
} from '../../data/centralBankOpsData';
import {
  type IctServiceTier,
  type IctThirdPartyProvider,
} from '../../data/enterpriseFinancialResilienceData';

interface ThirdPartyIctConcentrationPanelProps {
  providers: IctThirdPartyProvider[];
  institutionScope: FinancialInstitutionScope;
  onRunExitDrill: (providerId: string) => void;
  onAddProvider: (provider: IctThirdPartyProvider) => void;
}

const SERVICE_TIER_LABELS: Record<IctServiceTier, string> = {
  HYPERSCALER_CLOUD: 'Hyperscaler Cloud',
  PAYMENT_NETWORK: 'Payment & Clearing Rail',
  CORE_BANKING_ERP: 'Core Banking / MNC ERP',
  INSURANCE_CLAIMS_ACTUARIAL: 'Insurance Claims & Actuarial',
  MARKET_INFRA_CCP: 'Market Infra / CCP / FIX',
  CRYPTO_HSM_SECURITY: 'Sovereign HSM / Security',
};

export const ThirdPartyIctConcentrationPanel: React.FC<
  ThirdPartyIctConcentrationPanelProps
> = ({ providers, institutionScope, onRunExitDrill, onAddProvider }) => {
  const [tierFilter, setTierFilter] = useState<'ALL' | IctServiceTier>('ALL');
  const [showAddForm, setShowAddForm] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const [draftName, setDraftName] = useState('');
  const [draftLei, setDraftLei] = useState('549300NEWICT0000199');
  const [draftHq, setDraftHq] = useState('Germany (EU)');
  const [draftTier, setDraftTier] = useState<IctServiceTier>('INSURANCE_CLAIMS_ACTUARIAL');
  const [draftCif, setDraftCif] = useState('');
  const [draftSharePct, setDraftSharePct] = useState(28);
  const [draftFallback, setDraftFallback] = useState(
    '3DS OUTSCALE SecNumCloud 3.2 Warm Standby'
  );

  const visibleProviders = useMemo(() => {
    return providers.filter((p) => {
      if (
        institutionScope !== 'ALL' &&
        !p.institutionScopes.includes(institutionScope)
      ) {
        return false;
      }
      if (tierFilter !== 'ALL' && p.serviceTier !== tierFilter) {
        return false;
      }
      return true;
    });
  }, [providers, institutionScope, tierFilter]);

  const metrics = useMemo(() => {
    const highConcentration = visibleProviders.filter(
      (p) => p.dependentCriticalSharePct >= 35
    );
    const lowSubstitutability = visibleProviders.filter(
      (p) => p.substitutability === 'LOW_LOCKIN'
    );
    const verified72h = visibleProviders.filter(
      (p) => p.exitStrategyStatus === 'VERIFIED_72H'
    );
    const avgExitRto =
      visibleProviders.length > 0
        ? (
            visibleProviders.reduce((sum, p) => sum + p.exitRtoHours, 0) /
            visibleProviders.length
          ).toFixed(1)
        : '0.0';
    return {
      total: visibleProviders.length,
      highConcentrationCount: highConcentration.length,
      lowSubstitutabilityCount: lowSubstitutability.length,
      verified72hCount: verified72h.length,
      avgExitRto,
    };
  }, [visibleProviders]);

  const handleCreateProvider = (e: React.FormEvent) => {
    e.preventDefault();
    if (!draftName.trim() || !draftCif.trim()) return;

    const targetScope: Exclude<FinancialInstitutionScope, 'ALL'>[] =
      institutionScope === 'ALL'
        ? ['TIER1_BANK', 'INSURANCE', 'MNC_TREASURY']
        : [institutionScope];

    const created: IctThirdPartyProvider = {
      id: `ICT-${String(providers.length + 1).padStart(3, '0')}`,
      providerName: draftName.trim(),
      leiCode: draftLei.trim() || '549300AEGISROI00099',
      hqJurisdiction: draftHq.trim() || 'EU / EEA',
      serviceTier: draftTier,
      institutionScopes: targetScope,
      criticalImportantFunction: draftCif.trim(),
      dependentCriticalSharePct: Math.max(1, Math.min(95, Number(draftSharePct) || 20)),
      subcontractors4thParty: ['Regional Tier-IV Colocation', 'Sovereign Transit Spine'],
      substitutability: draftSharePct >= 35 ? 'LOW_LOCKIN' : 'MEDIUM',
      exitStrategyStatus: 'NEEDS_DRILL',
      lastExitDrillUtc: 'Pending Initial Exit Drill',
      exitRtoHours: 16,
      sovereignFallbackTarget: draftFallback.trim() || 'On-Premises Sovereign Standby',
      contractualAuditRightsDoraArt30: true,
      regulatoryOversightTag: 'DORA Art. 28 RoI · Solvency II / PRA SS2/21',
    };

    onAddProvider(created);
    setDraftName('');
    setDraftCif('');
    setShowAddForm(false);
    setNotice(
      `Registered ${created.providerName} (${created.id}) into DORA Register of Information (RoI).`
    );
  };

  const handleExportDoraRoiJson = () => {
    const generatedAtUtc = new Date().toISOString();
    const payload = {
      schema: 'AEGISCORE_DORA_ART28_REGISTER_OF_INFORMATION_V1',
      generatedAtUtc,
      institutionScope,
      concentrationThresholdPct: 35,
      summary: metrics,
      providers: visibleProviders,
    };
    const sha256Seal = deterministicSha256Hex(JSON.stringify(payload));
    const blob = new Blob(
      [JSON.stringify({ ...payload, sha256Seal }, null, 2)],
      { type: 'application/json;charset=utf-8' }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-dora-roi-ict-concentration-${generatedAtUtc.slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setNotice(
      `Exported SHA-256 sealed ESA / EBA / EIOPA / ESMA Register of Information (${sha256Seal.slice(0, 14)}…).`
    );
  };

  return (
    <div className="space-y-5" data-testid="third-party-ict-concentration-panel">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="space-y-1 max-w-3xl">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
            <Layers className="w-4 h-4 shrink-0" />
            <span>DORA Art. 28–30 · Solvency II Outsourcing · PRA SS2/21 · MNC Supply Chain</span>
          </div>
          <h2 className="text-lg font-bold text-slate-100">
            Third-Party ICT Concentration Risk &amp; Register of Information (RoI)
          </h2>
          <p className="text-xs text-slate-400 leading-relaxed">
            Maps Critical &amp; Important Functions (CIFs), fourth-party subcontractor chains, lock-in concentration thresholds (&ge;35%), and live 72-hour sovereign exit failover drills across Central Banks, Tier-1 Banks, Insurers, Asset Managers, and MNCs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setShowAddForm((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400" />
            <span>{showAddForm ? 'Cancel Provider' : 'Register ICT Provider'}</span>
          </button>
          <button
            type="button"
            onClick={handleExportDoraRoiJson}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export DORA RoI (.json)</span>
          </button>
        </div>
      </div>

      {notice && (
        <div className="px-3.5 py-2 rounded-lg bg-emerald-950/30 border border-emerald-800/70 text-xs font-mono text-emerald-200 flex items-center justify-between gap-2">
          <span>{notice}</span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Concentration KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[10.5px] text-slate-400">Critical ICT Providers (RoI)</div>
          <div className="text-xl font-bold text-slate-100 tabular-nums mt-0.5">
            {metrics.total}
          </div>
          <div className="text-[10.5px] text-slate-500">
            Scope: {INSTITUTION_SCOPE_LABELS[institutionScope]}
          </div>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[10.5px] text-slate-400">Concentration Alerts (&ge;35%)</div>
          <div
            className={`text-xl font-bold tabular-nums mt-0.5 ${
              metrics.highConcentrationCount > 0 ? 'text-amber-300' : 'text-emerald-400'
            }`}
          >
            {metrics.highConcentrationCount}
          </div>
          <div className="text-[10.5px] text-slate-500">
            {metrics.lowSubstitutabilityCount} low-substitutability lock-ins
          </div>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[10.5px] text-slate-400">72h Exit-Ready Providers</div>
          <div className="text-xl font-bold text-emerald-400 tabular-nums mt-0.5">
            {metrics.verified72hCount}/{metrics.total}
          </div>
          <div className="text-[10.5px] text-slate-500">Sovereign fallback verified</div>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[10.5px] text-slate-400">Mean Sovereign Exit RTO</div>
          <div className="text-xl font-bold text-cyan-300 tabular-nums mt-0.5">
            {metrics.avgExitRto}h
          </div>
          <div className="text-[10.5px] text-slate-500">DORA Art. 28(8) exit target</div>
        </div>
      </div>

      {/* Add ICT Provider Form */}
      {showAddForm && (
        <form
          onSubmit={handleCreateProvider}
          className="bg-slate-950 border border-cyan-800/60 rounded-xl p-4 grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono"
        >
          <div className="space-y-1">
            <label className="text-[10.5px] text-slate-400">ICT Provider Name</label>
            <input
              type="text"
              required
              value={draftName}
              onChange={(e) => setDraftName(e.target.value)}
              placeholder="e.g. Duck Creek Claims Cloud EU"
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-slate-100"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[10.5px] text-slate-400">LEI Code</label>
            <input
              type="text"
              value={draftLei}
              onChange={(e) => setDraftLei(e.target.value)}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-slate-100"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[10.5px] text-slate-400">Service Tier</label>
            <select
              value={draftTier}
              onChange={(e) => setDraftTier(e.target.value as IctServiceTier)}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-slate-100"
            >
              {(Object.keys(SERVICE_TIER_LABELS) as IctServiceTier[]).map((tier) => (
                <option key={tier} value={tier}>
                  {SERVICE_TIER_LABELS[tier]}
                </option>
              ))}
            </select>
          </div>
          <div className="space-y-1 md:col-span-2">
            <label className="text-[10.5px] text-slate-400">
              Critical / Important Function (CIF)
            </label>
            <input
              type="text"
              required
              value={draftCif}
              onChange={(e) => setDraftCif(e.target.value)}
              placeholder="e.g. Policyholder catastrophe claims processing & Solvency II reserve sync"
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-slate-100"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[10.5px] text-slate-400">
              Critical Dependency Share (%)
            </label>
            <input
              type="number"
              min={1}
              max={95}
              value={draftSharePct}
              onChange={(e) => setDraftSharePct(Number(e.target.value))}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-slate-100"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[10.5px] text-slate-400">HQ Jurisdiction</label>
            <input
              type="text"
              value={draftHq}
              onChange={(e) => setDraftHq(e.target.value)}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-slate-100"
            />
          </div>
          <div className="space-y-1 md:col-span-2">
            <label className="text-[10.5px] text-slate-400">Sovereign Exit Fallback</label>
            <input
              type="text"
              value={draftFallback}
              onChange={(e) => setDraftFallback(e.target.value)}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-slate-100"
            />
          </div>
          <div className="md:col-span-3 flex justify-end">
            <button
              type="submit"
              className="px-4 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold cursor-pointer"
            >
              Add to DORA RoI Register
            </button>
          </div>
        </form>
      )}

      {/* Service Tier Filter */}
      <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
        <button
          type="button"
          onClick={() => setTierFilter('ALL')}
          className={`px-2.5 py-1 rounded-md border cursor-pointer ${
            tierFilter === 'ALL'
              ? 'bg-cyan-500/20 border-cyan-500/60 text-cyan-200 font-semibold'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          All Tiers ({providers.length})
        </button>
        {(Object.keys(SERVICE_TIER_LABELS) as IctServiceTier[]).map((tier) => (
          <button
            key={tier}
            type="button"
            onClick={() => setTierFilter(tier)}
            className={`px-2.5 py-1 rounded-md border cursor-pointer ${
              tierFilter === tier
                ? 'bg-cyan-500/20 border-cyan-500/60 text-cyan-200 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            {SERVICE_TIER_LABELS[tier]}
          </button>
        ))}
      </div>

      {/* Provider Register Table */}
      <div className="overflow-x-auto bg-slate-950 border border-slate-800 rounded-xl">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 font-mono text-[10.5px] text-slate-400">
              <th className="py-3 px-3 font-semibold">Provider &amp; LEI</th>
              <th className="py-3 px-3 font-semibold">Critical Function &amp; 4th-Party Chain</th>
              <th className="py-3 px-3 font-semibold">Concentration</th>
              <th className="py-3 px-3 font-semibold">Sovereign Exit Target</th>
              <th className="py-3 px-3 font-semibold text-right">Exit Drill Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {visibleProviders.map((prov) => {
              const isConcentrated = prov.dependentCriticalSharePct >= 35;
              return (
                <tr key={prov.id} className="hover:bg-slate-900/50 transition-colors">
                  <td className="py-3 px-3 align-top max-w-[230px]">
                    <div className="font-semibold text-slate-100 flex items-center gap-1.5">
                      <Building2 className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                      <span>{prov.providerName}</span>
                    </div>
                    <div className="font-mono text-[10px] text-slate-400 mt-0.5">
                      {prov.id} · LEI {prov.leiCode}
                    </div>
                    <div className="text-[10.5px] text-slate-500 mt-0.5">
                      {prov.hqJurisdiction} · {SERVICE_TIER_LABELS[prov.serviceTier]}
                    </div>
                  </td>
                  <td className="py-3 px-3 align-top max-w-[280px]">
                    <div className="text-slate-200 leading-snug">
                      {prov.criticalImportantFunction}
                    </div>
                    <div className="text-[10.5px] font-mono text-slate-400 mt-1">
                      4th-Party: {prov.subcontractors4thParty.join(' · ')}
                    </div>
                    <div className="text-[10px] font-mono text-cyan-300 mt-0.5">
                      {prov.regulatoryOversightTag}
                    </div>
                  </td>
                  <td className="py-3 px-3 align-top font-mono tabular-nums whitespace-nowrap">
                    <div
                      className={`text-sm font-bold ${
                        isConcentrated ? 'text-amber-300' : 'text-emerald-400'
                      }`}
                    >
                      {prov.dependentCriticalSharePct}% CIF Share
                    </div>
                    {isConcentrated && (
                      <div className="inline-flex items-center gap-1 text-[10px] text-amber-400 mt-0.5">
                        <AlertTriangle className="w-3 h-3" />
                        <span>SPOF Concentration (&ge;35%)</span>
                      </div>
                    )}
                    <div className="text-[10px] text-slate-400 mt-0.5">
                      Lock-in: {prov.substitutability.replace('_', ' ')}
                    </div>
                  </td>
                  <td className="py-3 px-3 align-top max-w-[230px]">
                    <div className="text-slate-200 text-[11px] leading-snug">
                      {prov.sovereignFallbackTarget}
                    </div>
                    <div className="font-mono text-[10px] text-emerald-400 mt-1">
                      RTO: {prov.exitRtoHours}h · Art. 30 Audit Rights:{' '}
                      {prov.contractualAuditRightsDoraArt30 ? 'Signed' : 'Gap'}
                    </div>
                  </td>
                  <td className="py-3 px-3 align-top text-right font-mono whitespace-nowrap">
                    <div className="inline-flex flex-col items-end gap-1.5">
                      {prov.exitStrategyStatus === 'VERIFIED_72H' ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold text-[11px]">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>72h Exit Verified</span>
                        </span>
                      ) : prov.exitStrategyStatus === 'TESTED_ANNUAL' ? (
                        <span className="inline-flex items-center gap-1 text-cyan-300 font-semibold text-[11px]">
                          <ShieldCheck className="w-3.5 h-3.5" />
                          <span>Annual Drill Passed</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-amber-400 font-semibold text-[11px]">
                          <RefreshCw className="w-3.5 h-3.5" />
                          <span>Drill Required</span>
                        </span>
                      )}
                      <span className="text-[10px] text-slate-500">
                        {prov.lastExitDrillUtc}
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          onRunExitDrill(prov.id);
                          setNotice(
                            `Executed 72-hour sovereign failover exit drill for ${prov.providerName} — RTO verified & logged.`
                          );
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-900 hover:bg-emerald-950 border border-slate-700 hover:border-emerald-600 text-emerald-300 text-[10.5px] font-semibold cursor-pointer transition-colors"
                      >
                        <Play className="w-2.5 h-2.5" />
                        <span>Run 72h Exit Drill</span>
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
};
