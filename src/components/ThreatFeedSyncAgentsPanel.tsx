import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Bot,
  Bug,
  CheckCircle2,
  EyeOff,
  Pause,
  Play,
  RefreshCw,
  ShieldAlert,
  Zap,
  AlertTriangle,
} from 'lucide-react';

type SyncAgentCategory = 'CVE' | 'ZERO_DAY' | 'DARK_WEB';

interface ThreatFeedSyncAgent {
  id: string;
  name: string;
  category: SyncAgentCategory;
  status: 'ACTIVE' | 'PAUSED' | 'SYNCING';
  enabled: boolean;
  intervalSeconds: number;
  connectors: string[];
  lastSyncAt: string;
  nextSyncAt: string;
  lastSyncLatencyMs: number;
  totalRecordsSynced: number;
  deduplicatedCount: number;
  verifiedCount: number;
  cursorCheckpoint: string;
  lastReceiptSha256: string;
  lastSyncSummary: string;
}

interface SyncedThreatFeedRecord {
  id: string;
  agentId: string;
  category: SyncAgentCategory;
  title: string;
  indicatorValue: string;
  indicatorType: 'CVE' | 'IPv4' | 'Domain' | 'SHA-256';
  severity: 'critical' | 'high' | 'medium';
  confidenceScore: number;
  sourceConnector: string;
  cvssScore?: number;
  epssPercentile?: number;
  kevFlag?: boolean;
  exploitMaturity?: string;
  targetSectors: string[];
  mitreTechnique: string;
  summary: string;
  verified: boolean;
  syncedAt: string;
  sha256Fingerprint: string;
}

interface SyncAgentsResponse {
  agents: ThreatFeedSyncAgent[];
  records: SyncedThreatFeedRecord[];
  stats: {
    activeAgents: number;
    totalSyncedLifetime: number;
    totalVerifiedLifetime: number;
    cveCount: number;
    zeroDayCount: number;
    darkWebCount: number;
  };
}

const CATEGORY_META: Record<
  SyncAgentCategory,
  { label: string; icon: React.ComponentType<{ className?: string }>; accentClass: string }
> = {
  CVE: { label: 'CVE & CISA KEV', icon: Bug, accentClass: 'text-cyan-400' },
  ZERO_DAY: { label: 'Zero-Day & PoC', icon: Zap, accentClass: 'text-amber-400' },
  DARK_WEB: { label: 'Dark Web & Leaks', icon: EyeOff, accentClass: 'text-rose-400' },
};

function shortTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().slice(11, 19)} UTC`;
}

export const ThreatFeedSyncAgentsPanel: React.FC = () => {
  const [agents, setAgents] = useState<ThreatFeedSyncAgent[]>([]);
  const [records, setRecords] = useState<SyncedThreatFeedRecord[]>([]);
  const [stats, setStats] = useState<SyncAgentsResponse['stats'] | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | SyncAgentCategory>('ALL');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadAgents = useCallback(async () => {
    try {
      const res = await fetch('/api/feed-sync-agents');
      const data = await res.json();
      if (data?.ok) {
        setAgents(Array.isArray(data.agents) ? data.agents : []);
        setRecords(Array.isArray(data.records) ? data.records : []);
        setStats(data.stats || null);
        setErrorMsg(null);
      } else {
        setErrorMsg(data?.error || 'Unable to load threat feed sync agents.');
      }
    } catch {
      setErrorMsg('Unable to reach backend feed synchronization agents.');
    }
  }, []);

  useEffect(() => {
    loadAgents();
    const timer = window.setInterval(loadAgents, 20_000);
    return () => window.clearInterval(timer);
  }, [loadAgents]);

  const handleSyncSingle = async (agent: ThreatFeedSyncAgent) => {
    setBusyId(agent.id);
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/feed-sync-agents/${encodeURIComponent(agent.id)}/sync`, {
        method: 'POST',
      });
      const data = await res.json();
      if (data?.ok && data.state) {
        setAgents(data.state.agents || []);
        setRecords(data.state.records || []);
        setStats(data.state.stats || null);
        setNotice(
          `${agent.name} synchronized · latest indicator: ${data.newRecord?.indicatorValue || 'verified'}`
        );
      } else {
        setErrorMsg(data?.error || 'Sync failed.');
      }
    } catch {
      setErrorMsg('Failed to trigger agent sync.');
    } finally {
      setBusyId(null);
    }
  };

  const handleSyncAll = async () => {
    setBusyId('all');
    setErrorMsg(null);
    try {
      const res = await fetch('/api/feed-sync-agents/sync-all', { method: 'POST' });
      const data = await res.json();
      if (data?.ok && data.state) {
        setAgents(data.state.agents || []);
        setRecords(data.state.records || []);
        setStats(data.state.stats || null);
        setNotice(
          `Synchronized all ${data.syncedCount} autonomous agents (CVE, Zero-Day, Dark Web) with SHA-256 verification receipts.`
        );
      }
    } catch {
      setErrorMsg('Failed to trigger fleet agent synchronization.');
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleAgent = async (agent: ThreatFeedSyncAgent) => {
    setBusyId(agent.id);
    try {
      const res = await fetch(`/api/feed-sync-agents/${encodeURIComponent(agent.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !agent.enabled }),
      });
      const data = await res.json();
      if (data?.ok && data.state) {
        setAgents(data.state.agents || []);
        setStats(data.state.stats || null);
        setNotice(`${agent.name} ${!agent.enabled ? 'activated' : 'paused'}.`);
      }
    } catch {
      setErrorMsg('Failed to update sync agent status.');
    } finally {
      setBusyId(null);
    }
  };

  const handleIntervalChange = async (agent: ThreatFeedSyncAgent, intervalSeconds: number) => {
    setBusyId(agent.id);
    try {
      const res = await fetch(`/api/feed-sync-agents/${encodeURIComponent(agent.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ intervalSeconds }),
      });
      const data = await res.json();
      if (data?.ok && data.state) {
        setAgents(data.state.agents || []);
        setNotice(`Updated ${agent.name} polling interval to ${intervalSeconds}s.`);
      }
    } catch {
      setErrorMsg('Failed to update sync interval.');
    } finally {
      setBusyId(null);
    }
  };

  const filteredRecords = useMemo(() => {
    if (categoryFilter === 'ALL') return records;
    return records.filter((r) => r.category === categoryFilter);
  }, [records, categoryFilter]);

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 border-b border-slate-800 pb-4">
        <div>
          <div className="flex items-center gap-2 text-emerald-400 text-xs font-mono uppercase tracking-wider">
            <Bot className="w-4 h-4 shrink-0" />
            <span>Autonomous Threat-Feed Synchronization Agents</span>
          </div>
          <h3 className="text-base font-semibold text-slate-100 mt-1">
            Continuous CVE · Zero-Day · Dark Web Intelligence Harvesters
          </h3>
          <p className="text-xs text-slate-400 mt-0.5 tabular-nums">
            Server-managed collectors correlating NVD 2.0, CISA KEV, ZDI/Project Zero advisories, and Tor DLS monitors into verified SOC &amp; MISP/STIX pipelines
            {stats
              ? ` · ${stats.activeAgents}/3 agents active · ${stats.totalSyncedLifetime.toLocaleString()} synced · ${stats.totalVerifiedLifetime.toLocaleString()} verified`
              : ''}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={loadAgents}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-xs font-medium text-slate-200 hover:bg-slate-800 transition-colors cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            disabled={busyId === 'all'}
            onClick={handleSyncAll}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-emerald-500 text-slate-950 text-xs font-semibold hover:bg-emerald-400 transition-colors disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busyId === 'all' ? 'animate-spin' : ''}`} />
            <span>{busyId === 'all' ? 'Syncing Fleet…' : 'Sync All 3 Agents Now'}</span>
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="flex items-center gap-2 rounded-lg border border-rose-800/80 bg-rose-950/60 px-3 py-2 text-xs text-rose-200">
          <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
          <span>{errorMsg}</span>
        </div>
      )}

      {notice && (
        <div className="flex items-center gap-2 rounded-lg border border-emerald-800/80 bg-emerald-950/50 px-3 py-2 text-xs text-emerald-200">
          <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      {/* 3 Autonomous Agent Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3.5">
        {agents.map((agent) => {
          const meta = CATEGORY_META[agent.category];
          const Icon = meta.icon;
          const isBusy = busyId === agent.id || busyId === 'all';
          return (
            <div
              key={agent.id}
              className="rounded-lg border border-slate-800 bg-slate-950/75 p-4 flex flex-col justify-between gap-3"
            >
              <div className="space-y-2">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Icon className={`w-4 h-4 shrink-0 ${meta.accentClass}`} />
                    <span className="text-xs font-mono uppercase tracking-wide text-slate-300">
                      {meta.label}
                    </span>
                  </div>
                  <span
                    className={`text-[11px] font-mono font-semibold ${
                      agent.enabled ? 'text-emerald-400' : 'text-slate-500'
                    }`}
                  >
                    {agent.enabled ? 'ACTIVE' : 'PAUSED'}
                  </span>
                </div>

                <h4 className="text-sm font-semibold text-slate-100">{agent.name}</h4>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  {agent.connectors.join(' · ')}
                </p>

                <div className="grid grid-cols-3 gap-2 pt-1 font-mono text-[11px] tabular-nums">
                  <div className="rounded border border-slate-800 bg-slate-900/70 p-2">
                    <div className="text-slate-500 text-[10px]">SYNCED</div>
                    <div className="text-slate-100 font-semibold">
                      {agent.totalRecordsSynced.toLocaleString()}
                    </div>
                  </div>
                  <div className="rounded border border-slate-800 bg-slate-900/70 p-2">
                    <div className="text-slate-500 text-[10px]">VERIFIED</div>
                    <div className="text-emerald-400 font-semibold">
                      {agent.verifiedCount.toLocaleString()}
                    </div>
                  </div>
                  <div className="rounded border border-slate-800 bg-slate-900/70 p-2">
                    <div className="text-slate-500 text-[10px]">LATENCY</div>
                    <div className="text-cyan-300 font-semibold">{agent.lastSyncLatencyMs}ms</div>
                  </div>
                </div>

                <p className="text-[11px] text-slate-300 bg-slate-900/60 border border-slate-800/80 rounded p-2">
                  {agent.lastSyncSummary}
                </p>

                <div className="text-[10px] font-mono text-slate-500 space-y-0.5 tabular-nums">
                  <div>
                    Last: {shortTime(agent.lastSyncAt)} · Next: {shortTime(agent.nextSyncAt)}
                  </div>
                  <div className="truncate">Receipt SHA-256: {agent.lastReceiptSha256}</div>
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-800">
                <select
                  aria-label={`Sync interval for ${agent.name}`}
                  value={agent.intervalSeconds}
                  disabled={isBusy}
                  onChange={(e) => handleIntervalChange(agent, Number(e.target.value))}
                  className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] font-mono text-slate-200 focus:border-cyan-500 focus:outline-none"
                >
                  <option value={60}>Every 1m</option>
                  <option value={180}>Every 3m</option>
                  <option value={240}>Every 4m</option>
                  <option value={300}>Every 5m</option>
                  <option value={900}>Every 15m</option>
                </select>

                <div className="inline-flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => handleToggleAgent(agent)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-700 bg-slate-900 text-[11px] text-slate-300 hover:text-white cursor-pointer"
                  >
                    {agent.enabled ? (
                      <>
                        <Pause className="w-3 h-3" />
                        <span>Pause</span>
                      </>
                    ) : (
                      <>
                        <Play className="w-3 h-3" />
                        <span>Resume</span>
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => handleSyncSingle(agent)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-cyan-700 bg-cyan-950/70 text-[11px] font-medium text-cyan-300 hover:bg-cyan-900/70 cursor-pointer"
                  >
                    <RefreshCw className={`w-3 h-3 ${isBusy ? 'animate-spin' : ''}`} />
                    <span>Sync</span>
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Synchronized Records Stream */}
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-slate-400">
            <ShieldAlert className="w-3.5 h-3.5 text-cyan-400" />
            <span>Unified Synchronized Threat Stream</span>
          </div>

          <div className="inline-flex items-center gap-1 font-mono text-[11px]">
            {(['ALL', 'CVE', 'ZERO_DAY', 'DARK_WEB'] as const).map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategoryFilter(cat)}
                className={`px-2.5 py-1 rounded border transition-colors cursor-pointer ${
                  categoryFilter === cat
                    ? 'border-cyan-600 bg-cyan-950 text-cyan-300 font-semibold'
                    : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
                }`}
              >
                {cat === 'ALL'
                  ? `All (${records.length})`
                  : cat === 'ZERO_DAY'
                    ? 'Zero-Day'
                    : cat === 'DARK_WEB'
                      ? 'Dark Web'
                      : 'CVE'}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-mono uppercase text-slate-400">
                <th className="py-2 px-3">Feed &amp; Indicator</th>
                <th className="py-2 px-3">Advisory / Dark-Web Intelligence</th>
                <th className="py-2 px-3">Risk &amp; Sectors</th>
                <th className="py-2 px-3 text-right">Synced</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredRecords.slice(0, 12).map((rec) => (
                <tr key={rec.id} className="hover:bg-slate-900/60 transition-colors">
                  <td className="py-2.5 px-3 align-top font-mono text-[11px] whitespace-nowrap">
                    <div
                      className={`font-semibold ${
                        rec.category === 'CVE'
                          ? 'text-cyan-300'
                          : rec.category === 'ZERO_DAY'
                            ? 'text-amber-300'
                            : 'text-rose-300'
                      }`}
                    >
                      {rec.category.replace('_', '-')} · {rec.indicatorType}
                    </div>
                    <div className="text-slate-100 mt-0.5 max-w-[190px] truncate">
                      {rec.indicatorValue}
                    </div>
                    <div className="text-[10px] text-slate-500 mt-0.5">{rec.sourceConnector}</div>
                  </td>
                  <td className="py-2.5 px-3 align-top max-w-md">
                    <div className="font-semibold text-slate-100">{rec.title}</div>
                    <p className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">
                      {rec.summary}
                    </p>
                    <div className="text-[10px] font-mono text-slate-500 mt-1">
                      {rec.mitreTechnique} · Verified SHA-256 {rec.sha256Fingerprint.slice(0, 12)}…
                    </div>
                  </td>
                  <td className="py-2.5 px-3 align-top font-mono text-[11px] tabular-nums">
                    <div
                      className={
                        rec.severity === 'critical'
                          ? 'text-rose-400 font-semibold'
                          : rec.severity === 'high'
                            ? 'text-amber-300 font-semibold'
                            : 'text-slate-300'
                      }
                    >
                      {rec.severity.toUpperCase()} · {rec.confidenceScore}% conf
                      {rec.cvssScore ? ` · CVSS ${rec.cvssScore.toFixed(1)}` : ''}
                      {rec.kevFlag ? ' · CISA KEV' : ''}
                    </div>
                    <div className="text-[11px] text-slate-400 font-sans mt-0.5">
                      {rec.targetSectors.join(' · ')}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 align-top text-right font-mono text-[11px] text-slate-400 whitespace-nowrap tabular-nums">
                    {shortTime(rec.syncedAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
};
