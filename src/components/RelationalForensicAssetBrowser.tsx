import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Database,
  Server,
  Search,
  RefreshCw,
  Download,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  Clock,
  GitMerge,
  Layers,
  Activity,
  Link2,
  Check,
  Terminal,
  GitCompare,
  Plus,
  X,
} from 'lucide-react';
import { useFirebase } from '../context/FirebaseContext';
import {
  executeGraphQL,
  FORENSIC_ASSET_JOINS_QUERY,
  REGISTER_RELATIONAL_ASSET_MUTATION,
  RelationalForensicJoinResultGql,
  RelationalForensicAssetJoinGql,
} from '../lib/graphqlClient';

export interface PromotedRelationalEventPayload {
  assetCode: string;
  hostname: string;
  eventId: string;
  sourceTable: string;
  changeType: string;
  summary: string;
  integrityRef: string;
}

interface RelationalForensicAssetBrowserProps {
  onAppendEventToCustodyChain?: (ev: PromotedRelationalEventPayload) => void;
}

const ASSET_TIERS = [
  'ALL',
  'PERIMETER_DMZ',
  'SDDC_MICROSEG',
  'APP_WORKLOAD',
  'CORE_DATA_VAULT',
  'OT_ICS_PURDUE_L2',
] as const;

const CRITICALITIES = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'] as const;

const SOURCE_TABLE_LABELS: Record<string, string> = {
  ALL: 'All Joined Tables',
  forensic_ledger_entries: 'Forensic Ledger',
  threat_chain_snapshots: 'Threat Chains',
  nsx_microseg_policies: 'NSX-T Policies',
  red_team_exercises: 'Red Team Runs',
};

const SOURCE_TABLE_COLORS: Record<string, string> = {
  forensic_ledger_entries: '#22d3ee',
  threat_chain_snapshots: '#f59e0b',
  nsx_microseg_policies: '#34d399',
  red_team_exercises: '#a78bfa',
};

export const RelationalForensicAssetBrowser: React.FC<RelationalForensicAssetBrowserProps> = ({
  onAppendEventToCustodyChain,
}) => {
  const { user, signInWithGoogle } = useFirebase();
  const [tierFilter, setTierFilter] = useState<string>('ALL');
  const [criticalityFilter, setCriticalityFilter] = useState<string>('ALL');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [sourceTableFilter, setSourceTableFilter] = useState<string>('ALL');
  const [eventSeverityFilter, setEventSeverityFilter] = useState<'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'INFO'>('ALL');
  const [timeWindowFilter, setTimeWindowFilter] = useState<'ALL' | '2H' | '24H'>('ALL');

  const [joinResult, setJoinResult] = useState<RelationalForensicJoinResultGql | null>(null);
  const [selectedAssetCode, setSelectedAssetCode] = useState<string>('');
  const [highlightedEventId, setHighlightedEventId] = useState<string | null>(null);
  const [compareEventIds, setCompareEventIds] = useState<string[]>([]);
  const [showSqlPlan, setShowSqlPlan] = useState<boolean>(false);
  const [showRegisterForm, setShowRegisterForm] = useState<boolean>(false);
  const [newAssetCode, setNewAssetCode] = useState<string>('AST-DFIR-09');
  const [newHostname, setNewHostname] = useState<string>('forensic-tap-fra-09');
  const [newIpAddress, setNewIpAddress] = useState<string>('10.120.8.91');
  const [newTier, setNewTier] = useState<string>('CORE_DATA_VAULT');
  const [newCriticality, setNewCriticality] = useState<'CRITICAL' | 'HIGH' | 'MEDIUM'>('CRITICAL');
  const [newOsPlatform, setNewOsPlatform] = useState<string>('OpenBSD 7.6 PF / WireGuard');
  const [isRegistering, setIsRegistering] = useState<boolean>(false);
  const [registerNotice, setRegisterNotice] = useState<string | null>(null);
  const [promotedEventIds, setPromotedEventIds] = useState<Record<string, boolean>>({});
  const [graphqlLatencyMs, setGraphqlLatencyMs] = useState<number | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const timelineContainerRef = useRef<HTMLDivElement | null>(null);

  const runJoinQuery = async (tier: string, criticality: string, search: string) => {
    setIsLoading(true);
    setErrorMsg(null);
    try {
      const idToken = user && user.emailVerified ? await user.getIdToken() : null;
      const res = await executeGraphQL<{ forensicAssetJoins: RelationalForensicJoinResultGql }>(
        FORENSIC_ASSET_JOINS_QUERY,
        {
          tier: tier === 'ALL' ? undefined : tier,
          criticality: criticality === 'ALL' ? undefined : criticality,
          search: search.trim() || undefined,
        },
        idToken
      );
      setGraphqlLatencyMs(res.latencyMs);
      if (res.data?.forensicAssetJoins) {
        const data = res.data.forensicAssetJoins;
        setJoinResult(data);
        setSelectedAssetCode((prev) => {
          if (prev && data.records.some((r) => r.assetCode === prev)) return prev;
          return data.records[0]?.assetCode || '';
        });
      } else if (res.errors?.length) {
        setErrorMsg(res.errors[0].message);
      }
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Unable to execute relational forensic asset join.'
      );
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void runJoinQuery(tierFilter, criticalityFilter, searchTerm);
    }, 150);
    return () => window.clearTimeout(timer);
  }, [tierFilter, criticalityFilter, searchTerm, user?.uid, user?.emailVerified]);

  const selectedAsset: RelationalForensicAssetJoinGql | null = useMemo(() => {
    if (!joinResult?.records?.length) return null;
    return (
      joinResult.records.find((r) => r.assetCode === selectedAssetCode) ||
      joinResult.records[0]
    );
  }, [joinResult, selectedAssetCode]);

  const filteredStateHistory = useMemo(() => {
    if (!selectedAsset) return [];
    const nowMs = Date.now();
    return selectedAsset.stateHistory.filter((ev) => {
      if (sourceTableFilter !== 'ALL' && ev.sourceTable !== sourceTableFilter) return false;
      if (eventSeverityFilter !== 'ALL' && ev.severity !== eventSeverityFilter) return false;
      if (timeWindowFilter !== 'ALL') {
        const evMs = new Date(ev.timestampUtc).getTime();
        const maxAgeMs = timeWindowFilter === '2H' ? 2 * 3600 * 1000 : 24 * 3600 * 1000;
        if (Number.isFinite(evMs) && nowMs - evMs > maxAgeMs) return false;
      }
      return true;
    });
  }, [selectedAsset, sourceTableFilter, eventSeverityFilter, timeWindowFilter]);

  const handleRegisterPostgresAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    setRegisterNotice(null);
    if (!user || !user.emailVerified) {
      setRegisterNotice('Sign in with a verified operator account to persist new assets to PostgreSQL.');
      return;
    }
    setIsRegistering(true);
    try {
      const idToken = await user.getIdToken();
      const res = await executeGraphQL(
        REGISTER_RELATIONAL_ASSET_MUTATION,
        {
          input: {
            assetCode: newAssetCode.trim(),
            hostname: newHostname.trim(),
            ipAddress: newIpAddress.trim(),
            assetTier: newTier,
            osPlatform: newOsPlatform.trim(),
            criticality: newCriticality,
            ownerTeam: 'DFIR Incident Response',
            vulnerabilityCount: 0,
            edrCoverage: true,
          },
        },
        idToken
      );
      if (res.errors?.length) {
        setRegisterNotice(res.errors[0].message);
      } else {
        setRegisterNotice(`Registered ${newAssetCode.trim()} (${newHostname.trim()}) in PostgreSQL relational_assets.`);
        setShowRegisterForm(false);
        setSelectedAssetCode(newAssetCode.trim());
        await runJoinQuery(tierFilter, criticalityFilter, searchTerm);
      }
    } catch (err) {
      setRegisterNotice(err instanceof Error ? err.message : 'Unable to register asset.');
    } finally {
      setIsRegistering(false);
    }
  };

  // Reset compare pair when switching asset
  useEffect(() => {
    setCompareEventIds([]);
  }, [selectedAsset?.assetCode]);

  const comparedEvents = useMemo(() => {
    if (!selectedAsset || compareEventIds.length !== 2) return null;
    const first = selectedAsset.stateHistory.find((e) => e.eventId === compareEventIds[0]);
    const second = selectedAsset.stateHistory.find((e) => e.eventId === compareEventIds[1]);
    if (!first || !second) return null;
    const ordered = [first, second].sort((a, b) => a.timestampUtc.localeCompare(b.timestampUtc));
    const deltaMs = Math.abs(
      new Date(ordered[1].timestampUtc).getTime() - new Date(ordered[0].timestampUtc).getTime()
    );
    const deltaMin = Math.round(deltaMs / 60000);
    return { earlier: ordered[0], later: ordered[1], deltaMin };
  }, [selectedAsset, compareEventIds]);

  const joinCardinality = useMemo(() => {
    const recs = joinResult?.records || [];
    return {
      assets: recs.length,
      forensicLogs: recs.reduce((sum, r) => sum + r.forensicEventCount, 0),
      threatChains: recs.reduce((sum, r) => sum + r.threatChainCount, 0),
      nsxPolicies: recs.reduce((sum, r) => sum + r.nsxPolicyCount, 0),
      redTeamRuns: recs.reduce((sum, r) => sum + r.redTeamExerciseCount, 0),
    };
  }, [joinResult]);

  // Live parameterized SQL query preview (read-only documentation of Drizzle join, zero secrets)
  const parameterizedSqlPreview = useMemo(() => {
    const whereClauses: string[] = [];
    const params: string[] = [];
    if (tierFilter !== 'ALL') {
      params.push(`$1 = '${tierFilter}'`);
      whereClauses.push(`a.asset_tier = $${params.length}`);
    }
    if (criticalityFilter !== 'ALL') {
      params.push(`$${params.length + 1} = '${criticalityFilter}'`);
      whereClauses.push(`a.criticality = $${params.length}`);
    }
    if (searchTerm.trim()) {
      params.push(`$${params.length + 1} = '%${searchTerm.trim().replace(/'/g, '')}%'`);
      whereClauses.push(`(a.hostname ILIKE $${params.length} OR a.ip_address ILIKE $${params.length})`);
    }
    const whereSql = whereClauses.length > 0 ? `\nWHERE ${whereClauses.join('\n  AND ')}` : '';
    return {
      sql: `SELECT a.asset_code, a.hostname, a.asset_tier, a.criticality,\n       COUNT(DISTINCT f.id) AS forensic_events,\n       COUNT(DISTINCT t.id) AS threat_chains,\n       COUNT(DISTINCT n.id) AS nsx_policies,\n       COUNT(DISTINCT r.id) AS red_team_runs\nFROM relational_assets a\nLEFT JOIN forensic_ledger_entries f ON f.user_id = a.user_id\nLEFT JOIN threat_chain_snapshots t ON t.user_id = a.user_id\nLEFT JOIN nsx_microseg_policies n ON n.user_id = a.user_id\nLEFT JOIN red_team_exercises r ON r.user_id = a.user_id${whereSql}\nGROUP BY a.id\nORDER BY a.last_audited_at DESC;`,
      params,
    };
  }, [tierFilter, criticalityFilter, searchTerm]);

  // Responsive D3.js Chronological State-Change Timeline Strip for selected asset
  useEffect(() => {
    const container = timelineContainerRef.current;
    if (!container || !selectedAsset || filteredStateHistory.length === 0) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const drawTimeline = () => {
      const width = Math.max(280, container.clientWidth);
      const height = 82;
      const padLeft = 18;
      const padRight = 18;
      const axisY = 44;

      const root = d3.select(container);
      root.selectAll('*').remove();

      const sorted = [...filteredStateHistory].sort((a, b) =>
        a.timestampUtc.localeCompare(b.timestampUtc)
      );

      const svg = root
        .append('svg')
        .attr('width', width)
        .attr('height', height)
        .attr('viewBox', `0 0 ${width} ${height}`)
        .attr('role', 'img')
        .attr(
          'aria-label',
          `Chronological infrastructure state-change timeline for ${selectedAsset.hostname}`
        );

      const xScale = d3
        .scalePoint<string>()
        .domain(sorted.map((d) => d.eventId))
        .range([padLeft, width - padRight])
        .padding(0.25);

      svg
        .append('line')
        .attr('x1', padLeft)
        .attr('x2', width - padRight)
        .attr('y1', axisY)
        .attr('y2', axisY)
        .attr('stroke', '#334155')
        .attr('stroke-width', 1.5);

      const nodes = svg
        .selectAll('g.state-node')
        .data(sorted)
        .join('g')
        .attr('class', 'state-node')
        .attr('transform', (d) => `translate(${xScale(d.eventId) ?? padLeft},${axisY})`)
        .style('cursor', 'pointer')
        .on('click', (_ev, d) => {
          setHighlightedEventId((prev) => (prev === d.eventId ? null : d.eventId));
        });

      const circles = nodes
        .append('circle')
        .attr('r', (d) =>
          highlightedEventId === d.eventId || compareEventIds.includes(d.eventId) ? 7.5 : 5.5
        )
        .attr('fill', (d) => SOURCE_TABLE_COLORS[d.sourceTable] || '#38bdf8')
        .attr('stroke', (d) =>
          compareEventIds.includes(d.eventId)
            ? '#fbbf24'
            : highlightedEventId === d.eventId
            ? '#f8fafc'
            : '#0f172a'
        )
        .attr('stroke-width', (d) =>
          highlightedEventId === d.eventId || compareEventIds.includes(d.eventId) ? 2.2 : 1.5
        );

      if (!prefersReducedMotion) {
        circles.attr('opacity', 0).transition().duration(260).attr('opacity', 1);
      }

      nodes
        .append('text')
        .attr('y', -13)
        .attr('text-anchor', 'middle')
        .attr('fill', '#cbd5e1')
        .attr('font-size', '9px')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text((d) => d.timestampUtc.slice(11, 16) + 'Z');

      nodes
        .append('text')
        .attr('y', 22)
        .attr('text-anchor', 'middle')
        .attr('fill', (d) => SOURCE_TABLE_COLORS[d.sourceTable] || '#94a3b8')
        .attr('font-size', '8.5px')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text((d) => d.eventId.slice(0, 10));
    };

    drawTimeline();
    const ro = new ResizeObserver(() => drawTimeline());
    ro.observe(container);
    return () => ro.disconnect();
  }, [selectedAsset, filteredStateHistory, highlightedEventId, compareEventIds]);

  const handleToggleCompare = (eventId: string) => {
    setCompareEventIds((prev) => {
      if (prev.includes(eventId)) return prev.filter((id) => id !== eventId);
      if (prev.length >= 2) return [prev[1], eventId];
      return [...prev, eventId];
    });
  };

  const handleAutoCompareFirstLatest = () => {
    if (!selectedAsset || selectedAsset.stateHistory.length < 2) return;
    const sorted = [...selectedAsset.stateHistory].sort((a, b) =>
      a.timestampUtc.localeCompare(b.timestampUtc)
    );
    setCompareEventIds([sorted[0].eventId, sorted[sorted.length - 1].eventId]);
  };

  const handleExportJoinedDossier = () => {
    if (!joinResult) return;
    const payload = {
      exportedAtUtc: new Date().toISOString(),
      explorer: 'PostgreSQL Asset Explorer',
      relationalJoinTopology:
        'relational_assets LEFT JOIN forensic_ledger_entries LEFT JOIN threat_chain_snapshots LEFT JOIN nsx_microseg_policies LEFT JOIN red_team_exercises',
      sqlJoinLatencyMs: joinResult.sqlJoinLatencyMs,
      joinedTablesCount: joinResult.joinedTablesCount,
      filters: { tier: tierFilter, criticality: criticalityFilter, search: searchTerm },
      records: joinResult.records,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegiscore-postgresql-asset-explorer-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handlePromoteEvent = (
    asset: RelationalForensicAssetJoinGql,
    ev: RelationalForensicAssetJoinGql['stateHistory'][number]
  ) => {
    if (!onAppendEventToCustodyChain) return;
    onAppendEventToCustodyChain({
      assetCode: asset.assetCode,
      hostname: asset.hostname,
      eventId: ev.eventId,
      sourceTable: ev.sourceTable,
      changeType: ev.changeType,
      summary: ev.summary,
      integrityRef: ev.integrityRef,
    });
    setPromotedEventIds((prev) => ({ ...prev, [ev.eventId]: true }));
  };

  return (
    <section
      aria-label="PostgreSQL Asset Explorer and Relational Forensic Browser"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-cyan-400 font-semibold flex items-center gap-1.5">
              <Database className="w-3.5 h-3.5" />
              PostgreSQL Asset Explorer
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-300">
              Cloud SQL 5-Table Relational Forensic Join
            </span>
            {joinResult && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums text-emerald-400">
                  SQL Join {joinResult.sqlJoinLatencyMs}ms
                </span>
              </>
            )}
            {graphqlLatencyMs !== null && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums text-slate-400">
                  GQL {graphqlLatencyMs}ms
                </span>
              </>
            )}
          </div>
          <h2 className="text-base font-bold text-slate-100">
            Relational Forensic Logs, Asset Inventory &amp; Historical State Diff Analysis
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Joins PostgreSQL <span className="font-mono text-slate-300">relational_assets</span> with signed <span className="font-mono text-slate-300">forensic_ledger_entries</span>, lateral <span className="font-mono text-slate-300">threat_chain_snapshots</span>, <span className="font-mono text-slate-300">nsx_microseg_policies</span>, and <span className="font-mono text-slate-300">red_team_exercises</span> for deep incident state reconstruction.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setShowRegisterForm((v) => !v)}
            className={`px-3 py-1.5 rounded-lg border text-xs font-mono flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
              showRegisterForm
                ? 'bg-emerald-500/15 border-emerald-500/60 text-emerald-200'
                : 'bg-slate-800 hover:bg-slate-700 border-slate-700 text-emerald-300'
            }`}
          >
            {showRegisterForm ? <X className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />}
            {showRegisterForm ? 'Close Form' : 'Register Asset'}
          </button>
          <button
            type="button"
            onClick={() => setShowSqlPlan((v) => !v)}
            className={`px-3 py-1.5 rounded-lg border text-xs font-mono flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
              showSqlPlan
                ? 'bg-cyan-500/15 border-cyan-500/60 text-cyan-200'
                : 'bg-slate-800 hover:bg-slate-700 border-slate-700 text-slate-200'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            {showSqlPlan ? 'Hide SQL Plan' : 'Inspect SQL Join'}
          </button>
          <button
            type="button"
            onClick={() => void runJoinQuery(tierFilter, criticalityFilter, searchTerm)}
            disabled={isLoading}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 font-mono flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
            Refresh Join
          </button>
          <button
            type="button"
            onClick={handleExportJoinedDossier}
            disabled={!joinResult || joinResult.records.length === 0}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 border border-slate-700 text-xs text-cyan-300 font-mono flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export Join Dossier (JSON)
          </button>
        </div>
      </div>

      {/* Optional Inline Register PostgreSQL Asset Drawer */}
      {showRegisterForm && (
        <form
          onSubmit={(e) => void handleRegisterPostgresAsset(e)}
          className="p-4 rounded-lg bg-slate-950 border border-emerald-800/60 space-y-3 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono font-semibold text-emerald-300">
              Register Discovered Infrastructure Asset → PostgreSQL relational_assets
            </span>
            {!user && (
              <button
                type="button"
                onClick={() => void signInWithGoogle()}
                className="px-2.5 py-1 rounded bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 font-mono text-[11px] cursor-pointer"
              >
                Sign in to Persist
              </button>
            )}
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2 font-mono">
            <input
              value={newAssetCode}
              onChange={(e) => setNewAssetCode(e.target.value)}
              placeholder="AST-DFIR-09"
              required
              className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100"
            />
            <input
              value={newHostname}
              onChange={(e) => setNewHostname(e.target.value)}
              placeholder="Hostname"
              required
              className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100"
            />
            <input
              value={newIpAddress}
              onChange={(e) => setNewIpAddress(e.target.value)}
              placeholder="IP Address"
              required
              className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100"
            />
            <select
              value={newTier}
              onChange={(e) => setNewTier(e.target.value)}
              className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100"
            >
              {ASSET_TIERS.filter((t) => t !== 'ALL').map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
            <select
              value={newCriticality}
              onChange={(e) => setNewCriticality(e.target.value as 'CRITICAL' | 'HIGH' | 'MEDIUM')}
              className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100"
            >
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
            </select>
            <button
              type="submit"
              disabled={isRegistering}
              className="px-3 py-1.5 rounded bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-semibold cursor-pointer"
            >
              {isRegistering ? 'Writing SQL...' : 'Commit to PostgreSQL'}
            </button>
          </div>
          <input
            value={newOsPlatform}
            onChange={(e) => setNewOsPlatform(e.target.value)}
            placeholder="OS / Kernel Platform"
            required
            className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
          />
        </form>
      )}

      {registerNotice && (
        <div className="px-3.5 py-2 rounded-lg bg-slate-950 border border-cyan-800/70 text-xs font-mono text-cyan-200 flex items-center justify-between gap-2">
          <span>{registerNotice}</span>
          <button
            type="button"
            onClick={() => setRegisterNotice(null)}
            className="text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Collapsible Parameterized SQL Join Plan Preview */}
      {showSqlPlan && (
        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
            <span className="text-cyan-300 font-semibold flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5" />
              Parameterized Drizzle ORM PostgreSQL 16 Join Predicate
            </span>
            <span className="tabular-nums text-emerald-400">
              {parameterizedSqlPreview.params.length > 0
                ? `Bound Params: ${parameterizedSqlPreview.params.join(' · ')}`
                : 'No WHERE filter params bound (full tenant scan)'}
            </span>
          </div>
          <pre className="text-[11px] font-mono text-slate-200 overflow-x-auto leading-relaxed">
            {parameterizedSqlPreview.sql}
          </pre>
        </div>
      )}

      {/* 5-Table PostgreSQL Join Cardinality Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
        {[
          { table: 'relational_assets', label: 'Matched Assets', value: joinCardinality.assets, accent: 'text-slate-100' },
          { table: 'forensic_ledger_entries', label: 'Forensic Logs', value: joinCardinality.forensicLogs, accent: 'text-cyan-300' },
          { table: 'threat_chain_snapshots', label: 'Threat Chains', value: joinCardinality.threatChains, accent: 'text-amber-300' },
          { table: 'nsx_microseg_policies', label: 'NSX-T Policies', value: joinCardinality.nsxPolicies, accent: 'text-emerald-300' },
          { table: 'red_team_exercises', label: 'Red Team Runs', value: joinCardinality.redTeamRuns, accent: 'text-violet-300' },
        ].map((stat) => (
          <div
            key={stat.table}
            className="p-3 rounded-lg bg-slate-950/70 border border-slate-800 space-y-0.5"
          >
            <div className="text-[10px] font-mono text-slate-500 truncate">{stat.table}</div>
            <div className="flex items-baseline justify-between gap-2">
              <span className="text-xs text-slate-300">{stat.label}</span>
              <span className={`text-base font-bold font-mono tabular-nums ${stat.accent}`}>
                {stat.value}
              </span>
            </div>
          </div>
        ))}
      </div>

      {/* Relational Filter Toolbar */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] font-mono text-slate-400 mr-1">Tier:</span>
          {ASSET_TIERS.map((tier) => (
            <button
              key={tier}
              type="button"
              onClick={() => setTierFilter(tier)}
              className={`px-2 py-1 rounded text-[11px] font-mono border transition-colors whitespace-nowrap cursor-pointer ${
                tierFilter === tier
                  ? 'bg-cyan-500/15 border-cyan-500/60 text-cyan-200 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {tier}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            {CRITICALITIES.map((crit) => (
              <button
                key={crit}
                type="button"
                onClick={() => setCriticalityFilter(crit)}
                className={`px-2 py-1 rounded transition-colors cursor-pointer ${
                  criticalityFilter === crit
                    ? 'bg-slate-800 text-amber-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {crit}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-56">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search host, IP, incident..."
              aria-label="Search PostgreSQL forensic assets"
              className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/60"
            />
          </div>
        </div>
      </div>

      {errorMsg && (
        <div className="px-3.5 py-2.5 rounded-lg bg-amber-950/40 border border-amber-800/70 text-xs text-amber-200">
          {errorMsg}
        </div>
      )}

      {/* Master-Detail Split: Joined Asset Inventory Table (7 cols) + Historical State Drill-Down & Diff (5 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left: Joined Relational Asset Inventory */}
        <div className="xl:col-span-7 overflow-x-auto border border-slate-800 rounded-lg bg-slate-950/70">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 font-mono">
                <th className="py-2.5 px-3">Asset &amp; Hostname</th>
                <th className="py-2.5 px-3">Tier / Criticality</th>
                <th className="py-2.5 px-3 text-right">Forensic</th>
                <th className="py-2.5 px-3 text-right">Threats</th>
                <th className="py-2.5 px-3 text-right">NSX Rules</th>
                <th className="py-2.5 px-3">Latest Incident</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {!joinResult || joinResult.records.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-6 px-3 text-center text-slate-500 font-mono">
                    {isLoading
                      ? 'Executing PostgreSQL multi-table forensic join...'
                      : 'No relational assets matched the active filter criteria.'}
                  </td>
                </tr>
              ) : (
                joinResult.records.map((asset) => {
                  const isSelected = selectedAsset?.assetCode === asset.assetCode;
                  return (
                    <tr
                      key={asset.assetCode}
                      onClick={() => {
                        setSelectedAssetCode(asset.assetCode);
                        setHighlightedEventId(null);
                      }}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-cyan-950/40'
                          : 'hover:bg-slate-900/70'
                      }`}
                    >
                      <td className="py-2.5 px-3">
                        <div className="flex items-center gap-1.5 font-mono">
                          <Server className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                          <span className="text-slate-100 font-semibold">{asset.hostname}</span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 tabular-nums mt-0.5">
                          {asset.assetCode} · {asset.ipAddress} · {asset.osPlatform}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 font-mono">
                        <div className="text-[11px] text-slate-300">{asset.assetTier}</div>
                        <div
                          className={`text-[10px] font-semibold mt-0.5 ${
                            asset.criticality === 'CRITICAL'
                              ? 'text-red-400'
                              : asset.criticality === 'HIGH'
                              ? 'text-amber-400'
                              : 'text-emerald-400'
                          }`}
                        >
                          {asset.criticality} · {asset.edrCoverage ? 'EDR Active' : 'Optical Diode / No EDR'}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums text-cyan-300 font-semibold">
                        {asset.forensicEventCount}
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums text-amber-300 font-semibold">
                        {asset.threatChainCount}
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums text-emerald-300 font-semibold">
                        {asset.nsxPolicyCount}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                        {asset.latestIncidentId}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Right: Historical Infrastructure State-Change Drill-Down & State Diff Comparator */}
        <div className="xl:col-span-5 bg-slate-950/70 border border-slate-800 rounded-lg p-4 space-y-4">
          {selectedAsset ? (
            <>
              <div className="pb-3 border-b border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-xs font-mono">
                  <span className="text-cyan-300 font-semibold flex items-center gap-1.5">
                    <GitMerge className="w-3.5 h-3.5" />
                    {selectedAsset.assetCode}
                  </span>
                  <span className="text-slate-400 tabular-nums">
                    {selectedAsset.ipAddress}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-sm font-bold text-slate-100">{selectedAsset.hostname}</h3>
                  {selectedAsset.stateHistory.length >= 2 && (
                    <button
                      type="button"
                      onClick={handleAutoCompareFirstLatest}
                      className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[10px] font-mono text-amber-300 flex items-center gap-1 cursor-pointer"
                    >
                      <GitCompare className="w-3 h-3" />
                      Diff Baseline vs Latest
                    </button>
                  )}
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  {selectedAsset.latestStateSummary}
                </p>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] font-mono text-slate-400 pt-1">
                  <span>Owner: {selectedAsset.ownerTeam}</span>
                  <span aria-hidden="true">·</span>
                  <span>CVEs: {selectedAsset.vulnerabilityCount}</span>
                  <span aria-hidden="true">·</span>
                  <span>Red Team Runs: {selectedAsset.redTeamExerciseCount}</span>
                </div>
              </div>

              {/* Historical State Diff Comparator Panel */}
              {comparedEvents && (
                <div className="p-3 rounded-lg bg-amber-950/20 border border-amber-700/60 space-y-2 text-[11px] font-mono">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-amber-300 font-semibold flex items-center gap-1.5">
                      <GitCompare className="w-3.5 h-3.5" />
                      Historical State Transition Diff (Δ {comparedEvents.deltaMin}m)
                    </span>
                    <button
                      type="button"
                      onClick={() => setCompareEventIds([])}
                      className="text-slate-400 hover:text-slate-200 text-[10px] cursor-pointer"
                    >
                      Clear
                    </button>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="p-2 rounded bg-slate-950 border border-slate-800 space-y-1">
                      <div className="text-[10px] text-slate-500">T0 · {comparedEvents.earlier.eventId}</div>
                      <div className="text-cyan-300 font-semibold">{comparedEvents.earlier.changeType}</div>
                      <div className="text-[10px] text-slate-400">{comparedEvents.earlier.sourceTable}</div>
                      <div className="text-[10px] text-slate-300">Severity: {comparedEvents.earlier.severity}</div>
                    </div>
                    <div className="p-2 rounded bg-slate-950 border border-amber-700/50 space-y-1">
                      <div className="text-[10px] text-slate-500">T1 · {comparedEvents.later.eventId}</div>
                      <div className="text-amber-300 font-semibold">{comparedEvents.later.changeType}</div>
                      <div className="text-[10px] text-slate-400">{comparedEvents.later.sourceTable}</div>
                      <div className="text-[10px] text-slate-300">Severity: {comparedEvents.later.severity}</div>
                    </div>
                  </div>
                </div>
              )}

              {/* D3.js Asset State-Change Timeline Strip */}
              {filteredStateHistory.length > 0 && (
                <div className="rounded-lg bg-slate-900/90 border border-slate-800 p-2.5 space-y-1">
                  <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
                    <span>Infrastructure State-Change Timeline (Click node to highlight)</span>
                    <span className="tabular-nums">{filteredStateHistory.length} events</span>
                  </div>
                  <div ref={timelineContainerRef} className="w-full min-h-[82px]" />
                </div>
              )}

              {/* Joined Source Table + Severity & Time-Window Filters */}
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  {Object.entries(SOURCE_TABLE_LABELS).map(([tableKey, label]) => (
                    <button
                      key={tableKey}
                      type="button"
                      onClick={() => {
                        setSourceTableFilter(tableKey);
                        setHighlightedEventId(null);
                      }}
                      className={`px-2 py-1 rounded text-[10px] font-mono border transition-colors cursor-pointer ${
                        sourceTableFilter === tableKey
                          ? 'bg-slate-800 border-cyan-500/60 text-cyan-200 font-semibold'
                          : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono">
                  <div className="inline-flex p-0.5 bg-slate-900 border border-slate-800 rounded">
                    {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'INFO'] as const).map((sev) => (
                      <button
                        key={sev}
                        type="button"
                        onClick={() => setEventSeverityFilter(sev)}
                        className={`px-1.5 py-0.5 rounded cursor-pointer ${
                          eventSeverityFilter === sev
                            ? 'bg-slate-800 text-amber-300 font-semibold'
                            : 'text-slate-500 hover:text-slate-200'
                        }`}
                      >
                        {sev}
                      </button>
                    ))}
                  </div>
                  <div className="inline-flex p-0.5 bg-slate-900 border border-slate-800 rounded">
                    {(
                      [
                        { id: 'ALL', label: 'All Time' },
                        { id: '24H', label: '24h' },
                        { id: '2H', label: '2h' },
                      ] as const
                    ).map((win) => (
                      <button
                        key={win.id}
                        type="button"
                        onClick={() => setTimeWindowFilter(win.id)}
                        className={`px-1.5 py-0.5 rounded cursor-pointer ${
                          timeWindowFilter === win.id
                            ? 'bg-slate-800 text-cyan-300 font-semibold'
                            : 'text-slate-500 hover:text-slate-200'
                        }`}
                      >
                        {win.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Chronological State Changes */}
              <div className="space-y-2.5 max-h-80 overflow-y-auto pr-1">
                {filteredStateHistory.length === 0 ? (
                  <div className="text-xs text-slate-500 font-mono py-4 text-center">
                    No state-change events recorded for this table filter.
                  </div>
                ) : (
                  filteredStateHistory.map((ev) => {
                    const isHighlighted = highlightedEventId === ev.eventId;
                    const isCompared = compareEventIds.includes(ev.eventId);
                    const isPromoted = Boolean(promotedEventIds[ev.eventId]);
                    return (
                      <div
                        key={ev.eventId}
                        onClick={() =>
                          setHighlightedEventId((prev) => (prev === ev.eventId ? null : ev.eventId))
                        }
                        className={`p-3 rounded-lg bg-slate-900 border space-y-1.5 text-xs transition-colors cursor-pointer ${
                          isCompared
                            ? 'border-amber-400/80 bg-amber-950/15'
                            : isHighlighted
                            ? 'border-cyan-400/80 bg-cyan-950/20'
                            : 'border-slate-800 hover:border-slate-700'
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                          <span className="text-cyan-300 font-semibold">{ev.changeType}</span>
                          <span className="text-slate-500 tabular-nums flex items-center gap-1">
                            <Clock className="w-3 h-3" />
                            {ev.timestampUtc.replace('T', ' ').slice(0, 19)}Z
                          </span>
                        </div>

                        <p className="text-slate-200 leading-relaxed">{ev.summary}</p>

                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1.5 border-t border-slate-800/80 font-mono text-[10px]">
                          <span className="text-slate-400 flex items-center gap-1">
                            <Layers className="w-3 h-3 text-slate-500" />
                            {ev.sourceTable} · {ev.eventId}
                          </span>
                          <span
                            className={`font-semibold flex items-center gap-1 ${
                              ev.severity === 'CRITICAL'
                                ? 'text-red-400'
                                : ev.severity === 'HIGH'
                                ? 'text-amber-400'
                                : ev.severity === 'MEDIUM'
                                ? 'text-cyan-300'
                                : 'text-emerald-400'
                            }`}
                          >
                            {ev.severity === 'CRITICAL' || ev.severity === 'HIGH' ? (
                              <AlertTriangle className="w-3 h-3" />
                            ) : ev.severity === 'MEDIUM' ? (
                              <Activity className="w-3 h-3" />
                            ) : (
                              <CheckCircle2 className="w-3 h-3" />
                            )}
                            {ev.integrityRef}
                          </span>
                        </div>

                        <div className="pt-1 flex flex-wrap items-center justify-end gap-2">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleToggleCompare(ev.eventId);
                            }}
                            className={`px-2 py-1 rounded text-[10px] font-mono border flex items-center gap-1 transition-colors cursor-pointer ${
                              isCompared
                                ? 'bg-amber-500/20 border-amber-500/60 text-amber-200'
                                : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-300'
                            }`}
                          >
                            <GitCompare className="w-3 h-3" />
                            {isCompared ? 'Pinned for Diff' : 'Compare State'}
                          </button>

                          {onAppendEventToCustodyChain && (
                            <button
                              type="button"
                              disabled={isPromoted}
                              onClick={(e) => {
                                e.stopPropagation();
                                handlePromoteEvent(selectedAsset, ev);
                              }}
                              className={`px-2 py-1 rounded text-[10px] font-mono border flex items-center gap-1 transition-colors cursor-pointer ${
                                isPromoted
                                  ? 'bg-emerald-950/40 border-emerald-700/60 text-emerald-300 cursor-default'
                                  : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-cyan-300'
                              }`}
                            >
                              {isPromoted ? (
                                <>
                                  <Check className="w-3 h-3" />
                                  Appended to Custody Chain
                                </>
                              ) : (
                                <>
                                  <Link2 className="w-3 h-3" />
                                  Append to Custody Chain
                                </>
                              )}
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>

              <div className="pt-2 border-t border-slate-800 flex items-center gap-2 text-[11px] font-mono text-slate-500">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span>
                  Joined across {joinResult?.joinedTablesCount ?? 5} PostgreSQL tables · Read-only ACID snapshot
                </span>
              </div>
            </>
          ) : (
            <div className="py-10 text-center text-xs text-slate-500 font-mono">
              Select an infrastructure asset on the left to inspect its joined forensic state-change history.
            </div>
          )}
        </div>
      </div>
    </section>
  );
};

export const PostgresqlAssetExplorer = RelationalForensicAssetBrowser;
