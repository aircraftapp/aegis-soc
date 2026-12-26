import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  Code2,
  Download,
  Globe,
  Pause,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  Trash2,
} from 'lucide-react';

type ScheduledExportFormat = 'MISP_EVENT' | 'STIX_21_BUNDLE' | 'TAXII_21_ENVELOPE';
type ScheduleCadence = '5m' | '15m' | '1h' | '6h' | '24h';
type TlpMarking = 'TLP:RED' | 'TLP:AMBER+STRICT' | 'TLP:AMBER' | 'TLP:GREEN' | 'TLP:CLEAR';
type ExternalTaxiiAuthMode = 'SERVER_ENV_TOKEN' | 'MTLS_CLIENT_CERT' | 'NONE_PUBLIC_COLLECTION';
type ExportDigestAlgorithm = 'SHA-256' | 'SHA-512';

interface ThreatExportSchedule {
  id: string;
  name: string;
  format: ScheduledExportFormat;
  cadence: ScheduleCadence;
  cadenceSeconds: number;
  enabled: boolean;
  livePush: boolean;
  authMode: ExternalTaxiiAuthMode;
  digestAlgorithm: ExportDigestAlgorithm;
  maxRetries: number;
  minConfidence: number;
  onlyVerifiedFeeds: boolean;
  includeSyncedAgents: boolean;
  tlpMarking: TlpMarking;
  targetEndpoint: string;
  taxiiCollectionId: string;
  orgName: string;
  createdAt: string;
  lastRunAt: string | null;
  lastSuccessAt: string | null;
  nextRunAt: string;
  totalRuns: number;
  consecutiveFailures: number;
  lastIndicatorCount: number;
  lastDigestSha256: string | null;
  lastDigestSha512: string | null;
  lastHttpStatus?: number | null;
  lastDeliveryError?: string | null;
}

interface ThreatExportRunRecord {
  runId: string;
  scheduleId: string;
  scheduleName: string;
  format: ScheduledExportFormat;
  tlpMarking: TlpMarking;
  executedAt: string;
  trigger: 'SCHEDULED' | 'MANUAL';
  indicatorCount: number;
  verifiedOnly: boolean;
  targetEndpoint: string;
  deliveryMode?: 'LIVE_HTTPS_PUSH' | 'SIGNED_ARCHIVE';
  httpStatus?: number | null;
  remoteMessage?: string;
  latencyMs?: number;
  attempts: number;
  digestAlgorithm: ExportDigestAlgorithm;
  status: 'DELIVERED' | 'SIGNED_ARCHIVE' | 'REMOTE_ERROR';
  sha256Digest: string;
  sha512Digest: string;
  payloadSizeBytes: number;
  payloadPreview: Record<string, unknown>;
}

interface TaxiiProbeResult {
  reachable: boolean;
  httpStatus?: number | null;
  latencyMs?: number;
  mediaType?: string | null;
  discoveryTitle?: string | null;
  apiRootsCount?: number | null;
  message: string;
}

const FORMAT_LABELS: Record<ScheduledExportFormat, string> = {
  MISP_EVENT: 'MISP 2.4 JSON',
  STIX_21_BUNDLE: 'STIX 2.1 Bundle',
  TAXII_21_ENVELOPE: 'TAXII 2.1 Push',
};

const AUTH_MODE_LABELS: Record<ExternalTaxiiAuthMode, string> = {
  SERVER_ENV_TOKEN: 'Server Env Bearer Token',
  MTLS_CLIENT_CERT: 'mTLS Client Certificate',
  NONE_PUBLIC_COLLECTION: 'Public TAXII Collection',
};

function formatUtcShort(iso: string | null): string {
  if (!iso) return 'Pending first run';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().slice(11, 19)} UTC`;
}

export const MispStixExportSchedulerPanel: React.FC = () => {
  const [schedules, setSchedules] = useState<ThreatExportSchedule[]>([]);
  const [runs, setRuns] = useState<ThreatExportRunRecord[]>([]);
  const [serverEnvTokenConfigured, setServerEnvTokenConfigured] = useState<boolean>(false);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [syncingAll, setSyncingAll] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [probingTarget, setProbingTarget] = useState<string | null>(null);
  const [probeResult, setProbeResult] = useState<TaxiiProbeResult | null>(null);

  // Dispatch log filtering & payload inspection state
  const [runStatusFilter, setRunStatusFilter] = useState<
    'ALL' | 'DELIVERED' | 'SIGNED_ARCHIVE' | 'REMOTE_ERROR'
  >('ALL');
  const [runSearch, setRunSearch] = useState<string>('');
  const [inspectedRunId, setInspectedRunId] = useState<string | null>(null);

  // New schedule form state
  const [newName, setNewName] = useState('');
  const [newFormat, setNewFormat] = useState<ScheduledExportFormat>('TAXII_21_ENVELOPE');
  const [newCadence, setNewCadence] = useState<ScheduleCadence>('15m');
  const [newLivePush, setNewLivePush] = useState<boolean>(true);
  const [newAuthMode, setNewAuthMode] = useState<ExternalTaxiiAuthMode>('SERVER_ENV_TOKEN');
  const [newDigestAlgorithm, setNewDigestAlgorithm] = useState<ExportDigestAlgorithm>('SHA-512');
  const [newMaxRetries, setNewMaxRetries] = useState<number>(2);
  const [newMinConfidence, setNewMinConfidence] = useState<number>(85);
  const [newTlp, setNewTlp] = useState<TlpMarking>('TLP:AMBER+STRICT');
  const [newEndpoint, setNewEndpoint] = useState(
    'https://taxii2.fsisac.example/taxii2/collections/verified/objects/'
  );
  const [newCollectionId, setNewCollectionId] = useState('aegiscore-verified-prod');

  const applyServerState = useCallback(
    (payload: {
      schedules?: ThreatExportSchedule[];
      runs?: ThreatExportRunRecord[];
      serverEnvTokenConfigured?: boolean;
    }) => {
      if (Array.isArray(payload.schedules)) {
        setSchedules(payload.schedules);
      }
      if (Array.isArray(payload.runs)) {
        setRuns(payload.runs);
      }
      if (typeof payload.serverEnvTokenConfigured === 'boolean') {
        setServerEnvTokenConfigured(payload.serverEnvTokenConfigured);
      }
    },
    []
  );

  const fetchSchedulerState = useCallback(async () => {
    try {
      const res = await fetch('/api/threat-sharing/schedules');
      const data = await res.json();
      if (data?.ok) {
        applyServerState(data);
        setErrorMsg(null);
      } else {
        setErrorMsg(data?.error || 'Unable to load threat export scheduler.');
      }
    } catch {
      setErrorMsg('Unable to reach backend scheduler endpoint.');
    } finally {
      setLoading(false);
    }
  }, [applyServerState]);

  useEffect(() => {
    void fetchSchedulerState();
    const timer = window.setInterval(() => {
      void fetchSchedulerState();
    }, 25_000);
    return () => window.clearInterval(timer);
  }, [fetchSchedulerState]);

  const handleProbeTaxiiEndpoint = async (endpointUrl: string, key: string) => {
    const trimmed = endpointUrl.trim();
    if (!trimmed) {
      setErrorMsg('Enter an HTTPS STIX/TAXII endpoint URL before testing.');
      return;
    }
    setProbingTarget(key);
    setErrorMsg(null);
    setProbeResult(null);
    try {
      const res = await fetch('/api/threat-sharing/probe-taxii', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetEndpoint: trimmed }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data?.error || 'Unable to probe external TAXII endpoint.');
        return;
      }
      const result: TaxiiProbeResult = {
        reachable: Boolean(data.reachable),
        httpStatus: data.httpStatus ?? null,
        latencyMs: data.latencyMs,
        mediaType: data.mediaType ?? null,
        discoveryTitle: data.discoveryTitle ?? null,
        apiRootsCount: data.apiRootsCount ?? null,
        message: String(data.message || 'Probe completed.'),
      };
      setProbeResult(result);
      const discoverySuffix = result.discoveryTitle
        ? ` · Discovery: ${result.discoveryTitle}${
            typeof result.apiRootsCount === 'number' ? ` (${result.apiRootsCount} API roots)` : ''
          }`
        : '';
      setStatusNotice(`TAXII probe (${trimmed}): ${result.message}${discoverySuffix}`);
    } catch {
      setErrorMsg('Network error while testing external STIX/TAXII server.');
    } finally {
      setProbingTarget(null);
    }
  };

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusNotice(null);
    setBusyId('create');
    try {
      const res = await fetch('/api/threat-sharing/schedules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: newName.trim(),
          format: newFormat,
          cadence: newCadence,
          livePush: newLivePush,
          authMode: newAuthMode,
          digestAlgorithm: newDigestAlgorithm,
          maxRetries: newMaxRetries,
          minConfidence: newMinConfidence,
          onlyVerifiedFeeds: true,
          includeSyncedAgents: true,
          tlpMarking: newTlp,
          targetEndpoint: newEndpoint.trim(),
          taxiiCollectionId: newCollectionId.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok || !data?.ok) {
        setErrorMsg(data?.error || 'Could not create schedule.');
        return;
      }
      if (data.state) applyServerState(data.state);
      setNewName('');
      setProbeResult(null);
      setShowCreateForm(false);
      setStatusNotice(
        `Scheduled "${data.schedule.name}" (${FORMAT_LABELS[data.schedule.format as ScheduledExportFormat]} · ${data.schedule.livePush ? 'Live HTTPS Push' : 'Signed Archive'} · ${data.schedule.digestAlgorithm} · every ${data.schedule.cadence}).`
      );
    } catch {
      setErrorMsg('Failed to create export schedule.');
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleSchedule = async (sched: ThreatExportSchedule) => {
    setBusyId(sched.id);
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/threat-sharing/schedules/${encodeURIComponent(sched.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !sched.enabled }),
      });
      const data = await res.json();
      if (data?.ok && data.state) {
        applyServerState(data.state);
        setStatusNotice(
          `${sched.name} ${!sched.enabled ? 'resumed' : 'paused'} on backend scheduler.`
        );
      }
    } catch {
      setErrorMsg('Failed to update schedule state.');
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleLivePush = async (sched: ThreatExportSchedule) => {
    setBusyId(sched.id);
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/threat-sharing/schedules/${encodeURIComponent(sched.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ livePush: !sched.livePush }),
      });
      const data = await res.json();
      if (data?.ok && data.state) {
        applyServerState(data.state);
        setStatusNotice(
          `${sched.name} switched to ${!sched.livePush ? 'Direct External STIX/TAXII HTTPS Push' : 'Signed Local Archive Only'}.`
        );
      }
    } catch {
      setErrorMsg('Failed to toggle external push mode.');
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleDigestAlgorithm = async (sched: ThreatExportSchedule) => {
    const nextAlg: ExportDigestAlgorithm =
      sched.digestAlgorithm === 'SHA-512' ? 'SHA-256' : 'SHA-512';
    setBusyId(sched.id);
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/threat-sharing/schedules/${encodeURIComponent(sched.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ digestAlgorithm: nextAlg }),
      });
      const data = await res.json();
      if (data?.ok && data.state) {
        applyServerState(data.state);
        setStatusNotice(`Updated ${sched.name} integrity header signing to ${nextAlg}.`);
      }
    } catch {
      setErrorMsg('Failed to update digest algorithm.');
    } finally {
      setBusyId(null);
    }
  };

  const handleCadenceChange = async (sched: ThreatExportSchedule, cadence: ScheduleCadence) => {
    setBusyId(sched.id);
    try {
      const res = await fetch(`/api/threat-sharing/schedules/${encodeURIComponent(sched.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cadence }),
      });
      const data = await res.json();
      if (data?.ok && data.state) {
        applyServerState(data.state);
        setStatusNotice(`Updated ${sched.name} cadence to every ${cadence}.`);
      }
    } catch {
      setErrorMsg('Failed to change schedule cadence.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRunNow = async (sched: ThreatExportSchedule) => {
    setBusyId(sched.id);
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/threat-sharing/schedules/${encodeURIComponent(sched.id)}/run`, {
        method: 'POST',
      });
      const data = await res.json();
      if (data?.ok && data.state) {
        applyServerState(data.state);
        const run = data.run as ThreatExportRunRecord;
        const activeDigest =
          run.digestAlgorithm === 'SHA-512' ? run.sha512Digest : run.sha256Digest;
        const httpSummary = run.httpStatus
          ? `HTTP ${run.httpStatus}`
          : run.deliveryMode === 'LIVE_HTTPS_PUSH'
            ? 'Push Attempted'
            : 'Signed Archive';
        setStatusNotice(
          `Dispatched ${run.indicatorCount} verified IOC(s) via ${FORMAT_LABELS[sched.format]} (${httpSummary}, ${run.attempts} attempt${run.attempts === 1 ? '' : 's'}) · ${run.digestAlgorithm} ${String(activeDigest).slice(0, 16)}…`
        );
      } else {
        setErrorMsg(data?.error || 'Dispatch failed.');
      }
    } catch {
      setErrorMsg('Failed to execute scheduled export.');
    } finally {
      setBusyId(null);
    }
  };

  const handleSyncAllEnabled = async () => {
    setSyncingAll(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/threat-sharing/schedules/sync-all', {
        method: 'POST',
      });
      const data = await res.json();
      if (data?.ok && data.state) {
        applyServerState(data.state);
        const batchRuns: ThreatExportRunRecord[] = Array.isArray(data.runs) ? data.runs : [];
        const delivered = batchRuns.filter((r) => r.status === 'DELIVERED').length;
        const archived = batchRuns.filter((r) => r.status === 'SIGNED_ARCHIVE').length;
        const errored = batchRuns.filter((r) => r.status === 'REMOTE_ERROR').length;
        setStatusNotice(
          `Batch external sync completed across ${batchRuns.length} active pipeline(s): ${delivered} delivered, ${archived} signed archive, ${errored} remote fallback.`
        );
      } else {
        setErrorMsg(data?.error || 'Batch external sync failed.');
      }
    } catch {
      setErrorMsg('Failed to execute batch STIX/TAXII sync.');
    } finally {
      setSyncingAll(false);
    }
  };

  const handleDeleteSchedule = async (sched: ThreatExportSchedule) => {
    setBusyId(sched.id);
    try {
      const res = await fetch(`/api/threat-sharing/schedules/${encodeURIComponent(sched.id)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (data?.ok && data.state) {
        applyServerState(data.state);
        setStatusNotice(`Removed schedule "${sched.name}".`);
      }
    } catch {
      setErrorMsg('Failed to remove schedule.');
    } finally {
      setBusyId(null);
    }
  };

  const handleDownloadRunPayload = (run: ThreatExportRunRecord) => {
    const content = JSON.stringify(run.payloadPreview, null, 2);
    const blob = new Blob([content], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${run.runId.toLowerCase()}-${run.format.toLowerCase()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const activeCount = schedules.filter((s) => s.enabled).length;
  const livePushCount = schedules.filter((s) => s.enabled && s.livePush).length;
  const totalExports = schedules.reduce((acc, s) => acc + s.totalRuns, 0);

  const filteredRuns = useMemo(() => {
    const q = runSearch.trim().toLowerCase();
    return runs.filter((run) => {
      if (runStatusFilter !== 'ALL' && run.status !== runStatusFilter) return false;
      if (!q) return true;
      return (
        run.runId.toLowerCase().includes(q) ||
        run.scheduleName.toLowerCase().includes(q) ||
        run.targetEndpoint.toLowerCase().includes(q) ||
        run.sha256Digest.toLowerCase().includes(q) ||
        (run.sha512Digest && run.sha512Digest.toLowerCase().includes(q))
      );
    });
  }, [runs, runSearch, runStatusFilter]);

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 border-b border-slate-800 pb-4">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-cyan-400 text-xs font-mono">
            <CalendarClock className="w-4 h-4 shrink-0" />
            <span>Automated MISP &amp; External STIX/TAXII 2.1 Sync Scheduler</span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className={serverEnvTokenConfigured ? 'text-emerald-400' : 'text-slate-400'}>
              {serverEnvTokenConfigured
                ? 'Server Bearer Token: Configured'
                : 'Server Bearer Token: Env Optional'}
            </span>
          </div>
          <h3 className="text-base font-semibold text-slate-100 mt-1">
            Direct Verified-IOC Push to External STIX/TAXII 2.1 &amp; MISP Servers
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Recurring backend sync with DNS-checked HTTPS outbound guards, bounded retry/backoff, dual SHA-256 / SHA-512 payload digest headers, and signed fallback archives ·{' '}
            <span className="text-slate-200 font-mono tabular-nums">{activeCount}/{schedules.length} active</span> ·{' '}
            <span className="text-cyan-300 font-mono tabular-nums">{livePushCount} live HTTPS push</span> ·{' '}
            <span className="text-slate-200 font-mono tabular-nums">{totalExports} signed dispatches</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={syncingAll || activeCount === 0}
            onClick={() => void handleSyncAllEnabled()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-emerald-700/80 bg-emerald-950/60 text-xs font-semibold text-emerald-300 hover:bg-emerald-900/60 transition-colors cursor-pointer whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <Send className={`w-3.5 h-3.5 ${syncingAll ? 'animate-pulse' : ''}`} />
            <span>{syncingAll ? 'Syncing Active…' : 'Sync All Active'}</span>
          </button>
          <button
            type="button"
            onClick={() => void fetchSchedulerState()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-xs font-medium text-slate-200 hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={() => setShowCreateForm((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 text-slate-950 text-xs font-semibold hover:bg-cyan-300 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>{showCreateForm ? 'Close Builder' : 'New Export Schedule'}</span>
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="flex items-center gap-2 rounded-lg border border-rose-800/80 bg-rose-950/60 px-3 py-2 text-xs text-rose-200">
          <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
          <span>{errorMsg}</span>
        </div>
      )}

      {statusNotice && (
        <div className="flex items-center gap-2 rounded-lg border border-emerald-800/80 bg-emerald-950/50 px-3 py-2 text-xs text-emerald-200">
          <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
          <span>{statusNotice}</span>
        </div>
      )}

      {showCreateForm && (
        <form
          onSubmit={handleCreateSchedule}
          className="rounded-lg border border-slate-800 bg-slate-950/85 p-4 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3"
        >
          <label className="space-y-1 text-xs">
            <span className="text-slate-300 font-medium">Schedule Name</span>
            <input
              type="text"
              required
              minLength={3}
              maxLength={120}
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="FS-ISAC TAXII 2.1 Verified Sync"
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-slate-300 font-medium">Protocol Format</span>
            <select
              value={newFormat}
              onChange={(e) => setNewFormat(e.target.value as ScheduledExportFormat)}
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="TAXII_21_ENVELOPE">TAXII 2.1 Push Envelope (application/taxii+json)</option>
              <option value="STIX_21_BUNDLE">STIX 2.1 Bundle JSON (application/stix+json)</option>
              <option value="MISP_EVENT">MISP 2.4 Event JSON</option>
            </select>
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-slate-300 font-medium">Export Cadence</span>
            <select
              value={newCadence}
              onChange={(e) => setNewCadence(e.target.value as ScheduleCadence)}
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="5m">Every 5 minutes</option>
              <option value="15m">Every 15 minutes</option>
              <option value="1h">Every 1 hour</option>
              <option value="6h">Every 6 hours</option>
              <option value="24h">Every 24 hours</option>
            </select>
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-slate-300 font-medium">Delivery Transport</span>
            <select
              value={newLivePush ? 'LIVE_HTTPS_PUSH' : 'SIGNED_ARCHIVE'}
              onChange={(e) => setNewLivePush(e.target.value === 'LIVE_HTTPS_PUSH')}
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="LIVE_HTTPS_PUSH">Direct External STIX/TAXII HTTPS Push</option>
              <option value="SIGNED_ARCHIVE">Signed Local Archive Only</option>
            </select>
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-slate-300 font-medium">Server Authentication Profile</span>
            <select
              value={newAuthMode}
              onChange={(e) => setNewAuthMode(e.target.value as ExternalTaxiiAuthMode)}
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="SERVER_ENV_TOKEN">Server-Side Bearer Token (STIX_TAXII_API_TOKEN)</option>
              <option value="MTLS_CLIENT_CERT">mTLS Client Certificate (X.509)</option>
              <option value="NONE_PUBLIC_COLLECTION">Public Collection (No Auth Header)</option>
            </select>
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-slate-300 font-medium">Integrity Digest Header</span>
            <select
              value={newDigestAlgorithm}
              onChange={(e) => setNewDigestAlgorithm(e.target.value as ExportDigestAlgorithm)}
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 font-mono focus:border-cyan-500 focus:outline-none"
            >
              <option value="SHA-512">SHA-512 (512-bit · Recommended)</option>
              <option value="SHA-256">SHA-256 (256-bit Standard)</option>
            </select>
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-slate-300 font-medium">Max Retry Attempts (Backoff)</span>
            <select
              value={newMaxRetries}
              onChange={(e) => setNewMaxRetries(Number(e.target.value))}
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 font-mono focus:border-cyan-500 focus:outline-none"
            >
              <option value={1}>1 attempt (No retry)</option>
              <option value={2}>2 attempts (250ms backoff)</option>
              <option value={3}>3 attempts (250ms / 500ms backoff)</option>
            </select>
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-slate-300 font-medium">TLP Marking</span>
            <select
              value={newTlp}
              onChange={(e) => setNewTlp(e.target.value as TlpMarking)}
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="TLP:RED">TLP:RED</option>
              <option value="TLP:AMBER+STRICT">TLP:AMBER+STRICT</option>
              <option value="TLP:AMBER">TLP:AMBER</option>
              <option value="TLP:GREEN">TLP:GREEN</option>
              <option value="TLP:CLEAR">TLP:CLEAR</option>
            </select>
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-slate-300 font-medium tabular-nums">
              Min Confidence Threshold ({newMinConfidence}%)
            </span>
            <input
              type="range"
              min={50}
              max={100}
              value={newMinConfidence}
              onChange={(e) => setNewMinConfidence(Number(e.target.value))}
              className="w-full accent-cyan-400 mt-2"
            />
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-slate-300 font-medium">TAXII Collection ID</span>
            <input
              type="text"
              value={newCollectionId}
              onChange={(e) => setNewCollectionId(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 font-mono focus:border-cyan-500 focus:outline-none"
            />
          </label>

          <div className="space-y-1 text-xs md:col-span-2 lg:col-span-2">
            <span className="text-slate-300 font-medium block">
              External STIX/TAXII HTTPS Endpoint (DNS-verified public host only)
            </span>
            <div className="flex flex-col sm:flex-row gap-2">
              <input
                type="url"
                required
                value={newEndpoint}
                onChange={(e) => setNewEndpoint(e.target.value)}
                placeholder="https://taxii2.institution.org/taxii2/collections/verified/objects/"
                className="flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 font-mono focus:border-cyan-500 focus:outline-none"
              />
              <button
                type="button"
                disabled={probingTarget === 'builder'}
                onClick={() => void handleProbeTaxiiEndpoint(newEndpoint, 'builder')}
                className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg border border-cyan-700/80 bg-cyan-950/60 text-cyan-200 text-xs font-medium hover:bg-cyan-900/60 transition-colors cursor-pointer whitespace-nowrap shrink-0 disabled:opacity-50"
              >
                <Radio className="w-3.5 h-3.5" />
                <span>{probingTarget === 'builder' ? 'Testing…' : 'Test TAXII Server'}</span>
              </button>
            </div>
            {probeResult && (
              <div
                className={`text-[11px] font-mono pt-1 ${
                  probeResult.reachable ? 'text-emerald-300' : 'text-amber-300'
                }`}
              >
                {probeResult.message}
                {probeResult.discoveryTitle ? ` · ${probeResult.discoveryTitle}` : ''}
                {probeResult.mediaType ? ` · ${probeResult.mediaType}` : ''}
                {typeof probeResult.apiRootsCount === 'number'
                  ? ` · ${probeResult.apiRootsCount} API root(s)`
                  : ''}
              </div>
            )}
          </div>

          <div className="flex items-end justify-end lg:col-span-3 pt-1">
            <button
              type="submit"
              disabled={busyId === 'create'}
              className="w-full md:w-auto px-4 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold text-xs hover:bg-emerald-400 transition-colors disabled:opacity-50 cursor-pointer whitespace-nowrap"
            >
              {busyId === 'create' ? 'Saving…' : 'Activate Schedule'}
            </button>
          </div>
        </form>
      )}

      {/* Active Schedules Table */}
      <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
              <th className="py-2.5 px-3 font-medium">Schedule &amp; External Endpoint</th>
              <th className="py-2.5 px-3 font-medium">Protocol, Auth &amp; Digest</th>
              <th className="py-2.5 px-3 font-medium">Cadence</th>
              <th className="py-2.5 px-3 font-medium">Execution &amp; Health</th>
              <th className="py-2.5 px-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {loading && schedules.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-6 text-center text-slate-400">
                  Loading scheduled MISP/STIX/TAXII pipelines…
                </td>
              </tr>
            ) : (
              schedules.map((sched) => (
                <tr key={sched.id} className="hover:bg-slate-900/60 transition-colors">
                  <td className="py-3 px-3 align-top">
                    <div className="font-semibold text-slate-100 flex items-center gap-2">
                      <span>{sched.name}</span>
                      <span
                        className={`text-[11px] font-mono font-normal ${
                          sched.enabled ? 'text-emerald-400' : 'text-slate-500'
                        }`}
                      >
                        · {sched.enabled ? 'Active' : 'Paused'}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 mt-0.5 truncate max-w-md">
                      {sched.targetEndpoint}
                    </div>
                  </td>
                  <td className="py-3 px-3 align-top font-mono text-[11px] text-slate-300">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-cyan-300 font-semibold">{FORMAT_LABELS[sched.format]}</span>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className={sched.livePush ? 'text-emerald-300' : 'text-slate-400'}>
                        {sched.livePush ? 'Live HTTPS Push' : 'Signed Archive'}
                      </span>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <button
                        type="button"
                        disabled={busyId === sched.id}
                        onClick={() => void handleToggleDigestAlgorithm(sched)}
                        title="Click to toggle primary payload digest header between SHA-256 and SHA-512"
                        className="text-fuchsia-300 hover:text-fuchsia-200 underline decoration-dotted underline-offset-2 cursor-pointer"
                      >
                        {sched.digestAlgorithm || 'SHA-256'}
                      </button>
                    </div>
                    <div className="text-slate-400 mt-0.5">
                      {sched.tlpMarking} · &ge;{sched.minConfidence}% · {AUTH_MODE_LABELS[sched.authMode || 'SERVER_ENV_TOKEN']} · Retry x{sched.maxRetries ?? 2}
                    </div>
                  </td>
                  <td className="py-3 px-3 align-top">
                    <select
                      aria-label={`Cadence for ${sched.name}`}
                      value={sched.cadence}
                      disabled={busyId === sched.id}
                      onChange={(e) =>
                        void handleCadenceChange(sched, e.target.value as ScheduleCadence)
                      }
                      className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] font-mono text-slate-200 focus:border-cyan-500 focus:outline-none"
                    >
                      <option value="5m">5m</option>
                      <option value="15m">15m</option>
                      <option value="1h">1h</option>
                      <option value="6h">6h</option>
                      <option value="24h">24h</option>
                    </select>
                  </td>
                  <td className="py-3 px-3 align-top font-mono text-[11px] tabular-nums">
                    <div className="text-slate-200">
                      Runs: {sched.totalRuns} · IOCs: {sched.lastIndicatorCount}
                      {sched.lastHttpStatus ? (
                        <span className="text-emerald-400"> · HTTP {sched.lastHttpStatus}</span>
                      ) : null}
                    </div>
                    <div className="text-slate-400 mt-0.5 flex flex-wrap items-center gap-1.5">
                      <span>Next: {formatUtcShort(sched.nextRunAt)}</span>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span
                        title={sched.lastDeliveryError || 'Healthy'}
                        className={
                          (sched.consecutiveFailures ?? 0) > 0
                            ? 'text-amber-300'
                            : 'text-emerald-400'
                        }
                      >
                        {(sched.consecutiveFailures ?? 0) > 0
                          ? `${sched.consecutiveFailures} fallback`
                          : 'Healthy'}
                      </span>
                    </div>
                  </td>
                  <td className="py-3 px-3 align-top text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={busyId === sched.id}
                        onClick={() => void handleToggleLivePush(sched)}
                        title="Switch between Direct External STIX/TAXII HTTPS Push and Signed Archive"
                        className={`inline-flex items-center gap-1 px-2 py-1 rounded border text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                          sched.livePush
                            ? 'border-emerald-700/80 bg-emerald-950/50 text-emerald-300 hover:bg-emerald-900/50'
                            : 'border-slate-700 bg-slate-900 text-slate-300 hover:text-white'
                        }`}
                      >
                        <Globe className="w-3 h-3" />
                        <span>{sched.livePush ? 'Live Push' : 'Archive'}</span>
                      </button>
                      <button
                        type="button"
                        disabled={probingTarget === sched.id}
                        onClick={() => void handleProbeTaxiiEndpoint(sched.targetEndpoint, sched.id)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-700 bg-slate-900 text-slate-300 text-[11px] font-medium hover:text-cyan-300 hover:border-cyan-700 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                      >
                        <Radio className="w-3 h-3" />
                        <span>{probingTarget === sched.id ? 'Testing…' : 'Probe'}</span>
                      </button>
                      <button
                        type="button"
                        disabled={busyId === sched.id}
                        onClick={() => void handleRunNow(sched)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-cyan-700/80 bg-cyan-950/60 text-cyan-300 text-[11px] font-medium hover:bg-cyan-900/60 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                      >
                        <Play className="w-3 h-3" />
                        <span>Sync Now</span>
                      </button>
                      <button
                        type="button"
                        disabled={busyId === sched.id}
                        onClick={() => void handleToggleSchedule(sched)}
                        aria-label={sched.enabled ? 'Pause schedule' : 'Resume schedule'}
                        className="p-1.5 rounded border border-slate-700 bg-slate-900 text-slate-300 hover:text-white transition-colors cursor-pointer"
                      >
                        {sched.enabled ? (
                          <Pause className="w-3.5 h-3.5" />
                        ) : (
                          <Play className="w-3.5 h-3.5" />
                        )}
                      </button>
                      <button
                        type="button"
                        disabled={busyId === sched.id}
                        onClick={() => void handleDeleteSchedule(sched)}
                        aria-label={`Delete ${sched.name}`}
                        className="p-1.5 rounded border border-slate-700 bg-slate-900 text-slate-400 hover:text-rose-400 transition-colors cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Recent Signed Dispatch Audit Log */}
      <div className="space-y-3">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 text-xs">
          <span className="font-mono text-slate-300 flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
            <span>Recent SHA-256 / SHA-512 Verified External Sync Dispatches</span>
          </span>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3 h-3 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={runSearch}
                onChange={(e) => setRunSearch(e.target.value)}
                placeholder="Filter dispatches, digest..."
                aria-label="Filter STIX and TAXII export dispatches"
                className="rounded-lg border border-slate-800 bg-slate-950 pl-7 pr-2.5 py-1 text-[11px] text-slate-200 placeholder-slate-500 focus:border-cyan-500 focus:outline-none w-48"
              />
            </div>

            <div className="inline-flex items-center rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-[11px] font-mono">
              {(
                [
                  { id: 'ALL', label: 'All' },
                  { id: 'DELIVERED', label: 'Delivered' },
                  { id: 'SIGNED_ARCHIVE', label: 'Archive' },
                  { id: 'REMOTE_ERROR', label: 'Fallback' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setRunStatusFilter(tab.id)}
                  className={`px-2 py-0.5 rounded transition-colors cursor-pointer whitespace-nowrap ${
                    runStatusFilter === tab.id
                      ? 'bg-slate-800 text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <span className="font-mono text-[11px] text-slate-500 tabular-nums">
              {Math.min(6, filteredRuns.length)} / {filteredRuns.length}
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {filteredRuns.slice(0, 6).map((run) => {
            const isInspecting = inspectedRunId === run.runId;
            const statusColor =
              run.status === 'DELIVERED'
                ? 'text-emerald-400'
                : run.status === 'REMOTE_ERROR'
                  ? 'text-amber-300'
                  : 'text-cyan-300';
            const activeAlg = run.digestAlgorithm || 'SHA-256';
            const activeDigest =
              activeAlg === 'SHA-512' && run.sha512Digest ? run.sha512Digest : run.sha256Digest;
            return (
              <div
                key={run.runId}
                className="taxii-sync-card rounded-lg border border-slate-800 bg-slate-950/75 p-3 flex flex-col justify-between gap-2"
              >
                <div>
                  <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                    <span className="text-cyan-300 font-semibold">{run.runId}</span>
                    <span className={statusColor}>
                      {run.status}
                      {run.httpStatus ? ` · HTTP ${run.httpStatus}` : ''}
                    </span>
                  </div>
                  <div className="text-xs font-medium text-slate-100 mt-1 truncate">
                    {run.scheduleName}
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 mt-1 tabular-nums">
                    {FORMAT_LABELS[run.format]} · {run.indicatorCount} IOCs · {(run.payloadSizeBytes / 1024).toFixed(1)} KB
                    {typeof run.latencyMs === 'number' ? ` · ${run.latencyMs}ms` : ''}
                    {run.attempts > 1 ? ` · ${run.attempts} attempts` : ''}
                  </div>
                  {run.remoteMessage && (
                    <div className="text-[11px] text-slate-400 mt-1 line-clamp-2">
                      {run.remoteMessage}
                    </div>
                  )}
                  <div
                    className="text-[10px] font-mono text-slate-500 mt-1 truncate"
                    title={`${activeAlg}: ${activeDigest}`}
                  >
                    {activeAlg}: {activeDigest}
                  </div>
                  {isInspecting && (
                    <pre className="mt-2 max-h-40 overflow-auto rounded border border-slate-800 bg-slate-900/85 p-2 text-[10px] font-mono text-cyan-200 leading-relaxed">
                      {JSON.stringify(run.payloadPreview, null, 2)}
                    </pre>
                  )}
                </div>
                <div className="flex items-center justify-between pt-2 border-t border-slate-800/80 text-[11px] font-mono">
                  <span className="text-slate-400">
                    {formatUtcShort(run.executedAt)} · {run.deliveryMode === 'LIVE_HTTPS_PUSH' ? 'HTTPS Push' : 'Archive'}
                  </span>
                  <div className="inline-flex items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() =>
                        setInspectedRunId(isInspecting ? null : run.runId)
                      }
                      className="inline-flex items-center gap-1 text-slate-300 hover:text-cyan-200 cursor-pointer"
                    >
                      <Code2 className="w-3 h-3" />
                      <span>{isInspecting ? 'Hide' : 'Inspect'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDownloadRunPayload(run)}
                      className="inline-flex items-center gap-1 text-cyan-300 hover:text-cyan-200 cursor-pointer"
                    >
                      <Download className="w-3 h-3" />
                      <span>JSON</span>
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
};
