import React, { useEffect, useState } from 'react';
import {
  Activity,
  Code2,
  Crosshair,
  Database,
  RefreshCw,
  Server,
  ShieldCheck,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import { useFirebase } from '../context/FirebaseContext';
import {
  executeGraphQL,
  SOC_OVERVIEW_BATCH_QUERY,
  SocOverviewSnapshotGql,
  RelationalAssetGql,
  OpenSourceDbEngineGql,
} from '../lib/graphqlClient';

interface SocGraphqlTelemetryBarProps {
  onNavigateTab: (tab: any) => void;
}

const TIER_FILTERS = [
  'ALL',
  'PERIMETER_DMZ',
  'SDDC_MICROSEG',
  'APP_WORKLOAD',
  'CORE_DATA_VAULT',
  'OT_ICS_PURDUE_L2',
] as const;

const CRITICALITY_FILTERS = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'] as const;

export const SocGraphqlTelemetryBar: React.FC<SocGraphqlTelemetryBarProps> = ({
  onNavigateTab,
}) => {
  const { user } = useFirebase();
  const [tierFilter, setTierFilter] = useState<string>('ALL');
  const [criticalityFilter, setCriticalityFilter] = useState<string>('ALL');
  const [snapshot, setSnapshot] = useState<SocOverviewSnapshotGql | null>(null);
  const [assets, setAssets] = useState<RelationalAssetGql[]>([]);
  const [dbEngines, setDbEngines] = useState<OpenSourceDbEngineGql[]>([]);
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [showInspector, setShowInspector] = useState<boolean>(false);
  const [sdlText, setSdlText] = useState<string>('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const fetchBatchedTelemetry = async (tier: string, criticality: string) => {
    setIsLoading(true);
    setErrorMsg(null);
    try {
      const idToken = user && user.emailVerified ? await user.getIdToken() : null;
      const variables: Record<string, unknown> = {};
      if (tier !== 'ALL') variables.tier = tier;
      if (criticality !== 'ALL') variables.criticality = criticality;

      const res = await executeGraphQL<{
        socOverviewSnapshot: SocOverviewSnapshotGql;
        relationalAssets: RelationalAssetGql[];
        openSourceDatabases: OpenSourceDbEngineGql[];
      }>(SOC_OVERVIEW_BATCH_QUERY, variables, idToken);

      setLatencyMs(res.latencyMs);
      if (res.data) {
        setSnapshot(res.data.socOverviewSnapshot);
        setAssets(res.data.relationalAssets || []);
        setDbEngines(res.data.openSourceDatabases || []);
      } else if (res.errors?.length) {
        setErrorMsg(res.errors[0].message);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'GraphQL fetch failed');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    void fetchBatchedTelemetry(tierFilter, criticalityFilter);
  }, [tierFilter, criticalityFilter, user?.uid, user?.emailVerified]);

  const handleToggleInspector = async () => {
    const next = !showInspector;
    setShowInspector(next);
    if (next && !sdlText) {
      try {
        const resp = await fetch('/api/graphql/sdl');
        if (resp.ok) {
          setSdlText(await resp.text());
        }
      } catch {
        setSdlText('# Unable to load GraphQL SDL from /api/graphql/sdl');
      }
    }
  };

  return (
    <section
      aria-label="GraphQL SOC Telemetry and Relational Asset Federation"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Top Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-cyan-400 font-semibold uppercase tracking-wider flex items-center gap-1.5">
              <Database className="w-3.5 h-3.5" />
              GraphQL Telemetry Federation
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              Single-Roundtrip Batched Query
            </span>
            {latencyMs !== null && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums text-emerald-400">
                  {latencyMs}ms
                </span>
              </>
            )}
          </div>
          <h2 className="text-base font-semibold text-slate-100">
            Type-Safe SOC GraphQL Layer &amp; Relational Asset Inventory
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void fetchBatchedTelemetry(tierFilter, criticalityFilter)}
            disabled={isLoading}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 font-mono flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
            Refetch GraphQL
          </button>
          <button
            type="button"
            onClick={() => void handleToggleInspector()}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-cyan-300 font-mono flex items-center gap-1.5 cursor-pointer"
          >
            <Code2 className="w-3.5 h-3.5" />
            {showInspector ? 'Hide GraphQL SDL' : 'Inspect Query & SDL'}
            {showInspector ? (
              <ChevronUp className="w-3.5 h-3.5" />
            ) : (
              <ChevronDown className="w-3.5 h-3.5" />
            )}
          </button>
          <button
            type="button"
            onClick={() => onNavigateTab('red_team')}
            className="px-3 py-1.5 rounded-lg bg-red-600/20 hover:bg-red-600/30 border border-red-500/40 text-xs text-red-300 font-semibold flex items-center gap-1.5 cursor-pointer"
          >
            <Crosshair className="w-3.5 h-3.5" />
            Open Red Team Ops
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="px-3 py-2 rounded-lg bg-amber-950/50 border border-amber-800/70 text-xs text-amber-200">
          {errorMsg}
        </div>
      )}

      {/* Compact Batched Metrics Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-slate-400">Payload Savings</div>
          <div className="mt-1 text-lg font-bold font-mono tabular-nums text-emerald-400">
            {snapshot ? `${snapshot.batchedQuerySavingsPct}%` : '—'}
          </div>
          <div className="text-[10px] text-slate-500">vs. 6 REST endpoints</div>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-slate-400">Relational Assets</div>
          <div className="mt-1 text-lg font-bold font-mono tabular-nums text-slate-100">
            {snapshot ? snapshot.relationalAssetCount : assets.length}
          </div>
          <div className="text-[10px] text-slate-500">Filtered: {assets.length}</div>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-slate-400">Forensic Ledger</div>
          <div className="mt-1 text-lg font-bold font-mono tabular-nums text-cyan-300">
            {snapshot ? snapshot.forensicLedgerCount.toLocaleString() : '—'}
          </div>
          <div className="text-[10px] text-slate-500">Signed events indexed</div>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-slate-400">NSX-T / ATP Rules</div>
          <div className="mt-1 text-lg font-bold font-mono tabular-nums text-sky-300">
            {snapshot ? snapshot.nsxPolicyCount : '—'}
          </div>
          <div className="text-[10px] text-slate-500">Active SDDC policies</div>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-slate-400">Red Team Detection</div>
          <div className="mt-1 text-lg font-bold font-mono tabular-nums text-amber-300">
            {snapshot ? `${snapshot.avgRedTeamDetectionPct}%` : '—'}
          </div>
          <div className="text-[10px] text-slate-500">
            {snapshot ? `${snapshot.redTeamExercisesCount} TLPT runs` : 'ATT&CK score'}
          </div>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-slate-400">PQC Tunnel Coverage</div>
          <div className="mt-1 text-lg font-bold font-mono tabular-nums text-purple-300">
            {snapshot ? `${snapshot.pqcCoveragePct}%` : '—'}
          </div>
          <div className="text-[10px] text-slate-500">ML-KEM-768 hybrid</div>
        </div>
      </div>

      {/* Relational Asset Tier & Criticality Filters */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 pt-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-slate-400 font-mono mr-1">Tier:</span>
          {TIER_FILTERS.map((tier) => (
            <button
              key={tier}
              type="button"
              onClick={() => setTierFilter(tier)}
              className={`px-2 py-1 rounded text-[11px] font-mono border transition-colors cursor-pointer ${
                tierFilter === tier
                  ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {tier}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-slate-400 font-mono mr-1">Criticality:</span>
          {CRITICALITY_FILTERS.map((crit) => (
            <button
              key={crit}
              type="button"
              onClick={() => setCriticalityFilter(crit)}
              className={`px-2 py-1 rounded text-[11px] font-mono border transition-colors cursor-pointer ${
                criticalityFilter === crit
                  ? 'bg-amber-500/15 border-amber-500/50 text-amber-200 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {crit}
            </button>
          ))}
        </div>
      </div>

      {/* Relational Asset Table */}
      <div className="overflow-x-auto border border-slate-800 rounded-lg bg-slate-950/70">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400 font-mono">
              <th className="py-2 px-3">Asset Code</th>
              <th className="py-2 px-3">Hostname</th>
              <th className="py-2 px-3">IP Address</th>
              <th className="py-2 px-3">Tier</th>
              <th className="py-2 px-3">Platform</th>
              <th className="py-2 px-3">Criticality</th>
              <th className="py-2 px-3">Open CVEs</th>
              <th className="py-2 px-3">EDR</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {assets.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-4 px-3 text-center text-slate-500 font-mono">
                  No relational assets match the selected GraphQL filter variables.
                </td>
              </tr>
            ) : (
              assets.slice(0, 6).map((asset) => (
                <tr key={asset.assetCode} className="hover:bg-slate-900/70">
                  <td className="py-2 px-3 font-mono text-cyan-300 font-semibold">
                    {asset.assetCode}
                  </td>
                  <td className="py-2 px-3 font-mono text-slate-100 flex items-center gap-1.5">
                    <Server className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                    {asset.hostname}
                  </td>
                  <td className="py-2 px-3 font-mono tabular-nums text-slate-300">
                    {asset.ipAddress}
                  </td>
                  <td className="py-2 px-3 font-mono text-slate-400">{asset.assetTier}</td>
                  <td className="py-2 px-3 text-slate-300">{asset.osPlatform}</td>
                  <td className="py-2 px-3 font-mono font-semibold">
                    <span
                      className={
                        asset.criticality === 'CRITICAL'
                          ? 'text-red-400'
                          : asset.criticality === 'HIGH'
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                      }
                    >
                      {asset.criticality}
                    </span>
                  </td>
                  <td className="py-2 px-3 font-mono tabular-nums text-slate-200">
                    {asset.vulnerabilityCount}
                  </td>
                  <td className="py-2 px-3 font-mono">
                    {asset.edrCoverage ? (
                      <span className="text-emerald-400 flex items-center gap-1">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        Active
                      </span>
                    ) : (
                      <span className="text-amber-400 flex items-center gap-1">
                        <Activity className="w-3.5 h-3.5" />
                        Unmonitored
                      </span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Collapsible GraphQL Query & SDL Inspector */}
      {showInspector && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2 border-t border-slate-800">
          <div className="space-y-1.5">
            <div className="text-xs font-mono text-cyan-300 font-semibold">
              Active Batched Query (POST /api/graphql)
            </div>
            <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto max-h-56">
              {SOC_OVERVIEW_BATCH_QUERY}
            </pre>
            {dbEngines.length > 0 && (
              <div className="text-[11px] text-slate-400 pt-1">
                Federated Backends:{' '}
                <span className="font-mono text-slate-300">
                  {dbEngines.map((e) => `${e.name} (${e.license})`).join(' · ')}
                </span>
              </div>
            )}
          </div>
          <div className="space-y-1.5">
            <div className="text-xs font-mono text-emerald-300 font-semibold">
              Live Schema Definition Language (GET /api/graphql/sdl)
            </div>
            <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto max-h-56">
              {sdlText || '# Loading schema...'}
            </pre>
          </div>
        </div>
      )}
    </section>
  );
};
