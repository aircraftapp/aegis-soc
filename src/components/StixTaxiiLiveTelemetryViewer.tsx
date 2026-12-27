import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  Filter,
  GitBranch,
  Pause,
  Play,
  Plus,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  Send,
  ShieldCheck,
  Trash2,
} from 'lucide-react';

type ScheduledExportFormat = 'MISP_EVENT' | 'STIX_21_BUNDLE' | 'TAXII_21_ENVELOPE';

interface TaxiiPushTelemetryIndicatorSample {
  indicatorValue: string;
  indicatorType: string;
  category: string;
  severity: string;
  confidence: number;
  sourceName: string;
  cveId?: string;
}

interface TaxiiPushTelemetryEvent {
  eventId: string;
  runId: string;
  scheduleId: string;
  scheduleName: string;
  timestampUtc: string;
  protocol: ScheduledExportFormat;
  mediaType: string;
  collectionId: string;
  targetHost: string;
  targetEndpoint: string;
  deliveryMode: 'LIVE_HTTPS_PUSH' | 'SIGNED_ARCHIVE';
  status: 'DELIVERED' | 'SIGNED_ARCHIVE' | 'REMOTE_ERROR';
  trigger: 'SCHEDULED' | 'MANUAL';
  httpStatus: number | null;
  latencyMs: number;
  attempts: number;
  indicatorCount: number;
  payloadSizeBytes: number;
  tlpMarking: string;
  authMode: string;
  digestAlgorithm: 'SHA-256' | 'SHA-512';
  sha256Digest: string;
  sha512Digest: string;
  dnsGuardPassed: boolean;
  message: string;
  indicatorsSample: TaxiiPushTelemetryIndicatorSample[];
}

interface TelemetryMetrics {
  totalPushes: number;
  totalIndicatorsPushed: number;
  deliveredCount: number;
  archivedCount: number;
  fallbackCount: number;
  avgLatencyMs: number;
  activeSubscribers: number;
  serverEnvTokenConfigured: boolean;
}

type QueryFieldKey =
  | 'protocol'
  | 'status'
  | 'targetHost'
  | 'tlpMarking'
  | 'digestAlgorithm'
  | 'indicatorValue'
  | 'indicatorType'
  | 'severity'
  | 'sourceName'
  | 'cveId'
  | 'confidence'
  | 'latencyMs'
  | 'indicatorCount'
  | 'httpStatus';

type QueryOperator = 'equals' | 'not_equals' | 'contains' | 'not_contains' | 'gte' | 'lte';

interface DynamicQueryClause {
  id: string;
  field: QueryFieldKey;
  operator: QueryOperator;
  value: string;
  enabled: boolean;
}

interface QueryFieldMeta {
  key: QueryFieldKey;
  label: string;
  kind: 'string' | 'number';
  placeholder: string;
  suggestions?: string[];
}

const QUERY_FIELDS: QueryFieldMeta[] = [
  {
    key: 'indicatorValue',
    label: 'Indicator Value',
    kind: 'string',
    placeholder: 'e.g. 198.51.100 or CVE-',
  },
  {
    key: 'indicatorType',
    label: 'Indicator Type',
    kind: 'string',
    placeholder: 'IPv4, Domain, SHA256, CVE',
    suggestions: ['IPv4', 'Domain', 'SHA256', 'URL', 'CVE'],
  },
  {
    key: 'severity',
    label: 'IOC Severity',
    kind: 'string',
    placeholder: 'critical, high, medium',
    suggestions: ['critical', 'high', 'medium'],
  },
  {
    key: 'confidence',
    label: 'IOC Confidence (%)',
    kind: 'number',
    placeholder: '90',
  },
  {
    key: 'cveId',
    label: 'CVE Reference',
    kind: 'string',
    placeholder: 'CVE-2026-',
  },
  {
    key: 'sourceName',
    label: 'Feed Source',
    kind: 'string',
    placeholder: 'CISA KEV, NVD, MISP',
  },
  {
    key: 'protocol',
    label: 'Protocol',
    kind: 'string',
    placeholder: 'TAXII_21_ENVELOPE',
    suggestions: ['TAXII_21_ENVELOPE', 'STIX_21_BUNDLE', 'MISP_EVENT'],
  },
  {
    key: 'status',
    label: 'Delivery Status',
    kind: 'string',
    placeholder: 'DELIVERED',
    suggestions: ['DELIVERED', 'SIGNED_ARCHIVE', 'REMOTE_ERROR'],
  },
  {
    key: 'targetHost',
    label: 'Target Server Host',
    kind: 'string',
    placeholder: 'taxii.oasis-open.org',
  },
  {
    key: 'tlpMarking',
    label: 'TLP Marking',
    kind: 'string',
    placeholder: 'TLP:AMBER+STRICT',
    suggestions: ['TLP:RED', 'TLP:AMBER+STRICT', 'TLP:AMBER', 'TLP:GREEN', 'TLP:CLEAR'],
  },
  {
    key: 'latencyMs',
    label: 'Egress Latency (ms)',
    kind: 'number',
    placeholder: '120',
  },
  {
    key: 'indicatorCount',
    label: 'Batch IOC Count',
    kind: 'number',
    placeholder: '5',
  },
  {
    key: 'httpStatus',
    label: 'HTTP Status Code',
    kind: 'number',
    placeholder: '200',
  },
  {
    key: 'digestAlgorithm',
    label: 'Digest Algorithm',
    kind: 'string',
    placeholder: 'SHA-512',
    suggestions: ['SHA-256', 'SHA-512'],
  },
];

const QUERY_FIELD_MAP = new Map<QueryFieldKey, QueryFieldMeta>(
  QUERY_FIELDS.map((f) => [f.key, f])
);

const OPERATOR_LABELS: Record<QueryOperator, { label: string; symbol: string }> = {
  equals: { label: 'equals', symbol: '==' },
  not_equals: { label: 'does not equal', symbol: '!=' },
  contains: { label: 'contains', symbol: '~=' },
  not_contains: { label: 'excludes', symbol: '!~' },
  gte: { label: '≥ (at least)', symbol: '>=' },
  lte: { label: '≤ (at most)', symbol: '<=' },
};

const CORRELATION_PRESETS: Array<{
  id: string;
  label: string;
  combinator: 'AND' | 'OR';
  clauses: Omit<DynamicQueryClause, 'id'>[];
}> = [
  {
    id: 'high-conf-critical',
    label: 'High-Confidence Critical IOCs',
    combinator: 'AND',
    clauses: [
      { field: 'severity', operator: 'equals', value: 'critical', enabled: true },
      { field: 'confidence', operator: 'gte', value: '85', enabled: true },
    ],
  },
  {
    id: 'cve-correlated',
    label: 'CVE-Linked Indicators',
    combinator: 'AND',
    clauses: [{ field: 'cveId', operator: 'contains', value: 'CVE-', enabled: true }],
  },
  {
    id: 'taxii-live',
    label: 'TAXII 2.1 Envelopes',
    combinator: 'AND',
    clauses: [
      { field: 'protocol', operator: 'equals', value: 'TAXII_21_ENVELOPE', enabled: true },
    ],
  },
  {
    id: 'slow-or-fallback',
    label: 'Latency ≥ 100ms or Fallback',
    combinator: 'OR',
    clauses: [
      { field: 'latencyMs', operator: 'gte', value: '100', enabled: true },
      { field: 'status', operator: 'equals', value: 'REMOTE_ERROR', enabled: true },
    ],
  },
];

const PROTOCOL_SHORT: Record<ScheduledExportFormat, string> = {
  TAXII_21_ENVELOPE: 'TAXII 2.1',
  STIX_21_BUNDLE: 'STIX 2.1',
  MISP_EVENT: 'MISP 2.4',
};

function formatUtcTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().slice(11, 19)} UTC`;
}

function downloadJson(filename: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function matchStringOperator(
  candidates: string[],
  operator: QueryOperator,
  needleRaw: string
): boolean {
  const needle = needleRaw.trim().toLowerCase();
  if (!needle) return true;
  const normalized = candidates.map((c) => c.toLowerCase());
  switch (operator) {
    case 'equals':
      return normalized.some((v) => v === needle);
    case 'not_equals':
      return normalized.every((v) => v !== needle);
    case 'contains':
      return normalized.some((v) => v.includes(needle));
    case 'not_contains':
      return normalized.every((v) => !v.includes(needle));
    case 'gte':
      return normalized.some((v) => v >= needle);
    case 'lte':
      return normalized.some((v) => v <= needle);
    default:
      return true;
  }
}

function matchNumberOperator(
  candidates: number[],
  operator: QueryOperator,
  needleRaw: string
): boolean {
  const parsed = Number(needleRaw.trim());
  if (Number.isNaN(parsed)) return true;
  if (candidates.length === 0) return false;
  switch (operator) {
    case 'equals':
      return candidates.some((n) => n === parsed);
    case 'not_equals':
      return candidates.every((n) => n !== parsed);
    case 'gte':
      return candidates.some((n) => n >= parsed);
    case 'lte':
      return candidates.some((n) => n <= parsed);
    case 'contains':
      return candidates.some((n) => String(n).includes(needleRaw.trim()));
    case 'not_contains':
      return candidates.every((n) => !String(n).includes(needleRaw.trim()));
    default:
      return true;
  }
}

function evaluateClauseAgainstEvent(
  ev: TaxiiPushTelemetryEvent,
  clause: DynamicQueryClause
): boolean {
  if (!clause.enabled || !clause.value.trim()) return true;
  const iocs = ev.indicatorsSample || [];

  switch (clause.field) {
    case 'protocol':
      return matchStringOperator([ev.protocol, PROTOCOL_SHORT[ev.protocol]], clause.operator, clause.value);
    case 'status':
      return matchStringOperator([ev.status], clause.operator, clause.value);
    case 'targetHost':
      return matchStringOperator([ev.targetHost, ev.targetEndpoint, ev.scheduleName], clause.operator, clause.value);
    case 'tlpMarking':
      return matchStringOperator([ev.tlpMarking], clause.operator, clause.value);
    case 'digestAlgorithm':
      return matchStringOperator([ev.digestAlgorithm], clause.operator, clause.value);
    case 'indicatorValue':
      return matchStringOperator(
        iocs.map((i) => i.indicatorValue),
        clause.operator,
        clause.value
      );
    case 'indicatorType':
      return matchStringOperator(
        iocs.map((i) => i.indicatorType),
        clause.operator,
        clause.value
      );
    case 'severity':
      return matchStringOperator(
        iocs.map((i) => i.severity),
        clause.operator,
        clause.value
      );
    case 'sourceName':
      return matchStringOperator(
        iocs.map((i) => i.sourceName),
        clause.operator,
        clause.value
      );
    case 'cveId':
      return matchStringOperator(
        iocs.map((i) => i.cveId || '').filter(Boolean),
        clause.operator,
        clause.value
      );
    case 'confidence':
      return matchNumberOperator(
        iocs.map((i) => i.confidence),
        clause.operator,
        clause.value
      );
    case 'latencyMs':
      return matchNumberOperator([ev.latencyMs], clause.operator, clause.value);
    case 'indicatorCount':
      return matchNumberOperator([ev.indicatorCount], clause.operator, clause.value);
    case 'httpStatus':
      return matchNumberOperator(
        ev.httpStatus !== null ? [ev.httpStatus] : [],
        clause.operator,
        clause.value
      );
    default:
      return true;
  }
}

export const StixTaxiiLiveTelemetryViewer: React.FC = () => {
  const [events, setEvents] = useState<TaxiiPushTelemetryEvent[]>([]);
  const [metrics, setMetrics] = useState<TelemetryMetrics>({
    totalPushes: 0,
    totalIndicatorsPushed: 0,
    deliveredCount: 0,
    archivedCount: 0,
    fallbackCount: 0,
    avgLatencyMs: 0,
    activeSubscribers: 0,
    serverEnvTokenConfigured: false,
  });
  const [streamState, setStreamState] = useState<'CONNECTING' | 'CONNECTED' | 'PAUSED' | 'POLLING'>(
    'CONNECTING'
  );
  const [streamPaused, setStreamPaused] = useState<boolean>(false);
  const [queuedWhilePaused, setQueuedWhilePaused] = useState<number>(0);
  const [pushingBatch, setPushingBatch] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);

  const [statusFilter, setStatusFilter] = useState<
    'ALL' | 'DELIVERED' | 'SIGNED_ARCHIVE' | 'REMOTE_ERROR'
  >('ALL');
  const [protocolFilter, setProtocolFilter] = useState<'ALL' | ScheduledExportFormat>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);

  // Dynamic Query Filter Builder & Correlation State
  const [showQueryBuilder, setShowQueryBuilder] = useState<boolean>(true);
  const [queryCombinator, setQueryCombinator] = useState<'AND' | 'OR'>('AND');
  const [queryClauses, setQueryClauses] = useState<DynamicQueryClause[]>([
    {
      id: 'q-init-1',
      field: 'confidence',
      operator: 'gte',
      value: '80',
      enabled: false,
    },
  ]);
  const [activeCorrelationIndicator, setActiveCorrelationIndicator] = useState<string | null>(null);

  const pausedRef = useRef<boolean>(streamPaused);
  pausedRef.current = streamPaused;
  const bufferedEventsRef = useRef<TaxiiPushTelemetryEvent[]>([]);

  const fetchSnapshot = useCallback(async () => {
    try {
      const res = await fetch('/api/threat-sharing/telemetry-feed?limit=50');
      const data = await res.json();
      if (data?.ok) {
        const list: TaxiiPushTelemetryEvent[] = Array.isArray(data.events) ? data.events : [];
        setEvents(list);
        if (data.metrics) setMetrics(data.metrics);
        setExpandedEventId((prev) => prev ?? list[0]?.eventId ?? null);
        setErrorMsg(null);
      } else {
        setErrorMsg(data?.error || 'Unable to load STIX/TAXII telemetry feed.');
      }
    } catch {
      setErrorMsg('Unable to reach live STIX/TAXII telemetry endpoint.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchSnapshot();

    if (typeof window === 'undefined' || typeof EventSource === 'undefined') {
      setStreamState('POLLING');
      const timer = window.setInterval(() => void fetchSnapshot(), 12_000);
      return () => window.clearInterval(timer);
    }

    const es = new EventSource('/api/threat-sharing/telemetry-feed/stream');

    es.addEventListener('init', (ev: MessageEvent) => {
      try {
        const parsed = JSON.parse(ev.data) as {
          events?: TaxiiPushTelemetryEvent[];
          metrics?: TelemetryMetrics;
        };
        if (Array.isArray(parsed.events)) {
          setEvents(parsed.events);
          setExpandedEventId((prev) => prev ?? parsed.events?.[0]?.eventId ?? null);
        }
        if (parsed.metrics) setMetrics(parsed.metrics);
        setStreamState(pausedRef.current ? 'PAUSED' : 'CONNECTED');
        setLoading(false);
        setErrorMsg(null);
      } catch {
        // Ignore malformed init frame
      }
    });

    es.addEventListener('push', (ev: MessageEvent) => {
      try {
        const parsed = JSON.parse(ev.data) as {
          event?: TaxiiPushTelemetryEvent;
          metrics?: TelemetryMetrics;
        };
        if (parsed.metrics) setMetrics(parsed.metrics);
        if (parsed.event) {
          if (pausedRef.current) {
            bufferedEventsRef.current = [parsed.event, ...bufferedEventsRef.current].slice(0, 40);
            setQueuedWhilePaused(bufferedEventsRef.current.length);
          } else {
            setEvents((prev) => {
              const dedup = prev.filter((item) => item.eventId !== parsed.event?.eventId);
              return [parsed.event as TaxiiPushTelemetryEvent, ...dedup].slice(0, 80);
            });
          }
        }
      } catch {
        // Ignore malformed push frame
      }
    });

    es.onopen = () => {
      setStreamState(pausedRef.current ? 'PAUSED' : 'CONNECTED');
    };

    es.onerror = () => {
      setStreamState('POLLING');
    };

    return () => {
      es.close();
    };
  }, [fetchSnapshot]);

  const handleTogglePause = () => {
    if (streamPaused) {
      const queued = bufferedEventsRef.current;
      bufferedEventsRef.current = [];
      setQueuedWhilePaused(0);
      if (queued.length > 0) {
        setEvents((prev) => {
          const seen = new Set(queued.map((q) => q.eventId));
          return [...queued, ...prev.filter((e) => !seen.has(e.eventId))].slice(0, 80);
        });
      }
      setStreamPaused(false);
      setStreamState('CONNECTED');
    } else {
      setStreamPaused(true);
      setStreamState('PAUSED');
    }
  };

  const handleTriggerLivePushBatch = async () => {
    setPushingBatch(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await fetch('/api/threat-sharing/schedules/sync-all', {
        method: 'POST',
      });
      const data = await res.json();
      if (res.ok && data?.ok) {
        const count = Array.isArray(data.runs) ? data.runs.length : 0;
        setNoticeMsg(
          `Dispatched ${count} verified indicator pipeline(s); live telemetry frames recorded below.`
        );
        if (streamState !== 'CONNECTED') {
          await fetchSnapshot();
        }
      } else {
        setErrorMsg(data?.error || 'Could not trigger verified STIX/TAXII batch push.');
      }
    } catch {
      setErrorMsg('Network error while triggering STIX/TAXII push.');
    } finally {
      setPushingBatch(false);
    }
  };

  // Query Builder Mutators
  const addQueryClause = () => {
    setQueryClauses((prev) => [
      ...prev,
      {
        id: `q-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        field: 'indicatorValue',
        operator: 'contains',
        value: '',
        enabled: true,
      },
    ]);
  };

  const updateQueryClause = (
    id: string,
    patch: Partial<Omit<DynamicQueryClause, 'id'>>
  ) => {
    setQueryClauses((prev) =>
      prev.map((c) => {
        if (c.id !== id) return c;
        const next = { ...c, ...patch };
        if (patch.field) {
          const meta = QUERY_FIELD_MAP.get(patch.field);
          if (meta?.kind === 'number' && (next.operator === 'contains' || next.operator === 'not_contains')) {
            next.operator = 'gte';
          }
        }
        return next;
      })
    );
  };

  const removeQueryClause = (id: string) => {
    setQueryClauses((prev) => prev.filter((c) => c.id !== id));
  };

  const applyPreset = (presetId: string) => {
    const preset = CORRELATION_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setQueryCombinator(preset.combinator);
    setQueryClauses(
      preset.clauses.map((c, idx) => ({
        ...c,
        id: `preset-${preset.id}-${idx}-${Date.now()}`,
      }))
    );
    setActiveCorrelationIndicator(null);
    setShowQueryBuilder(true);
  };

  const resetAllFilters = () => {
    setStatusFilter('ALL');
    setProtocolFilter('ALL');
    setSearchQuery('');
    setActiveCorrelationIndicator(null);
    setQueryClauses([]);
  };

  const activeClauses = useMemo(
    () => queryClauses.filter((c) => c.enabled && c.value.trim().length > 0),
    [queryClauses]
  );

  const compiledQueryString = useMemo(() => {
    if (activeClauses.length === 0) {
      return 'ALL_FRAMES (no active correlation rules)';
    }
    return activeClauses
      .map((c) => {
        const meta = QUERY_FIELD_MAP.get(c.field);
        const sym = OPERATOR_LABELS[c.operator].symbol;
        const val = meta?.kind === 'number' ? c.value.trim() : `"${c.value.trim()}"`;
        return `${c.field} ${sym} ${val}`;
      })
      .join(` ${queryCombinator} `);
  }, [activeClauses, queryCombinator]);

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return events.filter((ev) => {
      if (statusFilter !== 'ALL' && ev.status !== statusFilter) return false;
      if (protocolFilter !== 'ALL' && ev.protocol !== protocolFilter) return false;

      if (activeCorrelationIndicator) {
        const hasMatch = ev.indicatorsSample.some(
          (i) => i.indicatorValue === activeCorrelationIndicator
        );
        if (!hasMatch) return false;
      }

      if (activeClauses.length > 0) {
        const matchesRules =
          queryCombinator === 'AND'
            ? activeClauses.every((clause) => evaluateClauseAgainstEvent(ev, clause))
            : activeClauses.some((clause) => evaluateClauseAgainstEvent(ev, clause));
        if (!matchesRules) return false;
      }

      if (!q) return true;
      return (
        ev.runId.toLowerCase().includes(q) ||
        ev.scheduleName.toLowerCase().includes(q) ||
        ev.targetHost.toLowerCase().includes(q) ||
        ev.collectionId.toLowerCase().includes(q) ||
        ev.sha256Digest.toLowerCase().includes(q) ||
        ev.sha512Digest.toLowerCase().includes(q) ||
        ev.indicatorsSample.some(
          (i) =>
            i.indicatorValue.toLowerCase().includes(q) ||
            (i.cveId && i.cveId.toLowerCase().includes(q)) ||
            i.sourceName.toLowerCase().includes(q)
        )
      );
    });
  }, [
    events,
    statusFilter,
    protocolFilter,
    searchQuery,
    activeClauses,
    queryCombinator,
    activeCorrelationIndicator,
  ]);

  // Cross-Push Indicator Correlation Summary
  const correlationSummary = useMemo(() => {
    const indicatorMap = new Map<
      string,
      {
        indicatorValue: string;
        indicatorType: string;
        severity: string;
        maxConfidence: number;
        hosts: Set<string>;
        protocols: Set<ScheduledExportFormat>;
        cves: Set<string>;
        occurrences: number;
      }
    >();

    for (const ev of filteredEvents) {
      for (const sample of ev.indicatorsSample) {
        const existing = indicatorMap.get(sample.indicatorValue);
        if (existing) {
          existing.occurrences += 1;
          existing.maxConfidence = Math.max(existing.maxConfidence, sample.confidence);
          existing.hosts.add(ev.targetHost);
          existing.protocols.add(ev.protocol);
          if (sample.cveId) existing.cves.add(sample.cveId);
        } else {
          indicatorMap.set(sample.indicatorValue, {
            indicatorValue: sample.indicatorValue,
            indicatorType: sample.indicatorType,
            severity: sample.severity,
            maxConfidence: sample.confidence,
            hosts: new Set([ev.targetHost]),
            protocols: new Set([ev.protocol]),
            cves: new Set(sample.cveId ? [sample.cveId] : []),
            occurrences: 1,
          });
        }
      }
    }

    const clusters = Array.from(indicatorMap.values())
      .sort((a, b) => b.occurrences - a.occurrences || b.maxConfidence - a.maxConfidence)
      .slice(0, 6);

    const uniqueHosts = new Set(filteredEvents.map((e) => e.targetHost)).size;
    const uniqueCves = new Set(
      filteredEvents.flatMap((e) => e.indicatorsSample.map((i) => i.cveId).filter(Boolean))
    ).size;

    return { clusters, uniqueHosts, uniqueCves, uniqueIndicators: indicatorMap.size };
  }, [filteredEvents]);

  // Build responsive SVG latency bars + p95 trendline for latest 20 filtered frames
  const chartPoints = useMemo(() => {
    const recent = [...filteredEvents].slice(0, 20).reverse();
    const maxLatency = Math.max(100, ...recent.map((e) => e.latencyMs));
    const sortedLat = [...recent.map((e) => e.latencyMs)].sort((a, b) => a - b);
    const p95 =
      sortedLat.length > 0
        ? sortedLat[Math.min(sortedLat.length - 1, Math.floor(sortedLat.length * 0.95))]
        : 0;
    return { recent, maxLatency, p95 };
  }, [filteredEvents]);

  return (
    <section
      aria-label="Live STIX/TAXII 2.1 Verified Indicator Push Telemetry Feed"
      className="rounded-xl border border-slate-800 bg-slate-900/75 overflow-hidden"
    >
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <span className="inline-flex items-center gap-1.5 text-cyan-400">
              <Radio className="w-3.5 h-3.5 shrink-0" />
              <span>STIX/TAXII 2.1 Push Telemetry &amp; Correlation Engine</span>
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="inline-flex items-center gap-1.5">
              {streamState === 'CONNECTED' && (
                <span
                  className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"
                  aria-hidden="true"
                />
              )}
              <span
                className={
                  streamState === 'CONNECTED'
                    ? 'text-emerald-400'
                    : streamState === 'PAUSED'
                      ? 'text-amber-300'
                      : 'text-slate-400'
                }
              >
                {streamState === 'CONNECTED'
                  ? 'SSE Stream Connected'
                  : streamState === 'PAUSED'
                    ? `Stream Paused${queuedWhilePaused > 0 ? ` (${queuedWhilePaused} queued)` : ''}`
                    : streamState === 'POLLING'
                      ? 'Polling Fallback'
                      : 'Connecting…'}
              </span>
            </span>
          </div>
          <h3 className="text-base font-semibold text-slate-100">
            Live Telemetry Feed &amp; Dynamic Indicator Correlation for External STIX/TAXII 2.1 Servers
          </h3>
          <p className="text-xs text-slate-400">
            Real-time egress audit stream with multi-clause AND/OR query filtering, cross-push CVE/indicator correlation, DNS public-host guards, and dual SHA-256 / SHA-512 payload digests.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={pushingBatch}
            onClick={() => void handleTriggerLivePushBatch()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <Send className={`w-3.5 h-3.5 ${pushingBatch ? 'animate-pulse' : ''}`} />
            <span>{pushingBatch ? 'Pushing Batch…' : 'Push Verified Batch'}</span>
          </button>

          <button
            type="button"
            onClick={() => setShowQueryBuilder((v) => !v)}
            data-testid="toggle-taxii-query-builder-btn"
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              showQueryBuilder || activeClauses.length > 0
                ? 'border-cyan-700/80 bg-cyan-950/60 text-cyan-200'
                : 'border-slate-700 bg-slate-950 hover:bg-slate-800 text-slate-200'
            }`}
          >
            <Filter className="w-3.5 h-3.5 text-cyan-400" />
            <span>
              Query Builder{activeClauses.length > 0 ? ` (${activeClauses.length})` : ''}
            </span>
          </button>

          <button
            type="button"
            onClick={handleTogglePause}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-950 hover:bg-slate-800 text-xs font-medium text-slate-200 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            {streamPaused ? <Play className="w-3.5 h-3.5 text-emerald-400" /> : <Pause className="w-3.5 h-3.5 text-amber-300" />}
            <span>{streamPaused ? 'Resume Stream' : 'Pause Stream'}</span>
          </button>

          <button
            type="button"
            onClick={() => void fetchSnapshot()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-950 hover:bg-slate-800 text-xs font-medium text-slate-200 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh</span>
          </button>

          <button
            type="button"
            onClick={() =>
              downloadJson(
                `stix-taxii-correlated-telemetry-${new Date().toISOString().slice(0, 10)}.json`,
                {
                  queryExpression: compiledQueryString,
                  combinator: queryCombinator,
                  matchedFrames: filteredEvents.length,
                  correlatedIndicators: correlationSummary.uniqueIndicators,
                  events: filteredEvents,
                }
              )
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-950 hover:bg-slate-800 text-xs font-medium text-slate-200 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export Correlated JSON</span>
          </button>
        </div>
      </div>

      {/* Notices */}
      {errorMsg && (
        <div className="mx-5 mt-3 flex items-center gap-2 rounded-lg border border-rose-800/80 bg-rose-950/60 px-3 py-2 text-xs text-rose-200">
          <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
          <span>{errorMsg}</span>
        </div>
      )}
      {noticeMsg && (
        <div className="mx-5 mt-3 flex items-center gap-2 rounded-lg border border-emerald-800/80 bg-emerald-950/50 px-3 py-2 text-xs text-emerald-200">
          <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
          <span>{noticeMsg}</span>
        </div>
      )}

      {/* 4-Column Tabular KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-slate-800 border-b border-slate-800 bg-slate-950/50 mt-3">
        <div className="px-5 py-3">
          <div className="text-xs text-slate-400">Captured Push Frames</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-slate-100">
            {metrics.totalPushes.toLocaleString()}
          </div>
          <div className="text-[11px] font-mono text-slate-500 tabular-nums">
            {metrics.deliveredCount} delivered · {metrics.archivedCount} archived
          </div>
        </div>
        <div className="px-5 py-3">
          <div className="text-xs text-slate-400">Verified IOCs Pushed</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-cyan-300">
            {metrics.totalIndicatorsPushed.toLocaleString()}
          </div>
          <div className="text-[11px] font-mono text-slate-500 tabular-nums">
            {correlationSummary.uniqueIndicators} correlated · {correlationSummary.uniqueCves} CVEs
          </div>
        </div>
        <div className="px-5 py-3">
          <div className="text-xs text-slate-400">Mean / p95 Egress Latency</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-emerald-400">
            {metrics.avgLatencyMs} ms <span className="text-xs text-slate-400">/ {chartPoints.p95} ms</span>
          </div>
          <div className="text-[11px] font-mono text-slate-500 tabular-nums">
            {metrics.fallbackCount} fallback archive(s)
          </div>
        </div>
        <div className="px-5 py-3">
          <div className="text-xs text-slate-400">Outbound Security Guard</div>
          <div className="mt-1 text-lg font-semibold font-mono text-emerald-400">
            Public HTTPS Only
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            {metrics.serverEnvTokenConfigured
              ? 'Server Bearer Token Active'
              : 'Dual SHA-256 / SHA-512 Signed'}
          </div>
        </div>
      </div>

      {/* Dynamic Query Filter Builder & Indicator Correlation Workbench */}
      {showQueryBuilder && (
        <div
          data-testid="taxii-dynamic-query-builder"
          className="px-5 py-4 border-b border-slate-800 bg-slate-950/60 space-y-3"
        >
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="inline-flex items-center gap-1.5 font-semibold text-slate-100">
                <Filter className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span>Dynamic Correlation Query Builder</span>
              </span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <div className="inline-flex items-center rounded-md border border-slate-800 bg-slate-900 p-0.5 font-mono text-[11px]">
                {(['AND', 'OR'] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setQueryCombinator(mode)}
                    className={`px-2 py-0.5 rounded transition-colors cursor-pointer whitespace-nowrap ${
                      queryCombinator === mode
                        ? 'bg-cyan-500/20 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    Match {mode}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {CORRELATION_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => applyPreset(preset.id)}
                  className="px-2.5 py-1 rounded-md border border-slate-800 bg-slate-900 hover:bg-slate-800 text-[11px] font-mono text-slate-300 hover:text-cyan-200 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  {preset.label}
                </button>
              ))}
              <button
                type="button"
                onClick={addQueryClause}
                data-testid="add-taxii-query-clause-btn"
                className="px-2.5 py-1 rounded-md border border-cyan-700/80 bg-cyan-950/60 hover:bg-cyan-900/70 text-[11px] font-mono font-semibold text-cyan-200 inline-flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                <Plus className="w-3 h-3" />
                <span>Add Rule</span>
              </button>
              <button
                type="button"
                onClick={resetAllFilters}
                className="px-2.5 py-1 rounded-md border border-slate-800 bg-slate-900 hover:bg-slate-800 text-[11px] font-mono text-slate-400 hover:text-slate-200 inline-flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Reset</span>
              </button>
            </div>
          </div>

          {/* Rule Rows */}
          {queryClauses.length > 0 && (
            <div className="space-y-2">
              {queryClauses.map((clause, idx) => {
                const fieldMeta = QUERY_FIELD_MAP.get(clause.field) || QUERY_FIELDS[0];
                const allowedOperators: QueryOperator[] =
                  fieldMeta.kind === 'number'
                    ? ['gte', 'lte', 'equals', 'not_equals']
                    : ['contains', 'equals', 'not_equals', 'not_contains'];

                return (
                  <div
                    key={clause.id}
                    className="flex flex-wrap items-center gap-2 text-xs font-mono"
                  >
                    <input
                      type="checkbox"
                      checked={clause.enabled}
                      onChange={(e) =>
                        updateQueryClause(clause.id, { enabled: e.target.checked })
                      }
                      aria-label={`Toggle rule ${idx + 1}`}
                      className="rounded border-slate-700 bg-slate-900 text-cyan-400 focus:ring-cyan-500 cursor-pointer"
                    />
                    <span className="w-10 text-[10px] text-slate-500 text-right shrink-0">
                      {idx === 0 ? 'WHERE' : queryCombinator}
                    </span>

                    <select
                      value={clause.field}
                      onChange={(e) =>
                        updateQueryClause(clause.id, {
                          field: e.target.value as QueryFieldKey,
                          enabled: true,
                        })
                      }
                      aria-label="Correlation query field"
                      className="rounded-md border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                    >
                      {QUERY_FIELDS.map((f) => (
                        <option key={f.key} value={f.key}>
                          {f.label}
                        </option>
                      ))}
                    </select>

                    <select
                      value={clause.operator}
                      onChange={(e) =>
                        updateQueryClause(clause.id, {
                          operator: e.target.value as QueryOperator,
                          enabled: true,
                        })
                      }
                      aria-label="Correlation query operator"
                      className="rounded-md border border-slate-800 bg-slate-900 px-2 py-1.5 text-xs text-cyan-300 focus:border-cyan-500 focus:outline-none"
                    >
                      {allowedOperators.map((op) => (
                        <option key={op} value={op}>
                          {OPERATOR_LABELS[op].label}
                        </option>
                      ))}
                    </select>

                    <input
                      type={fieldMeta.kind === 'number' ? 'number' : 'text'}
                      value={clause.value}
                      list={fieldMeta.suggestions ? `dl-${clause.id}` : undefined}
                      onChange={(e) =>
                        updateQueryClause(clause.id, {
                          value: e.target.value,
                          enabled: true,
                        })
                      }
                      placeholder={fieldMeta.placeholder}
                      aria-label="Correlation query value"
                      className="flex-1 min-w-[160px] rounded-md border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                    />
                    {fieldMeta.suggestions && (
                      <datalist id={`dl-${clause.id}`}>
                        {fieldMeta.suggestions.map((s) => (
                          <option key={s} value={s} />
                        ))}
                      </datalist>
                    )}

                    <button
                      type="button"
                      onClick={() => removeQueryClause(clause.id)}
                      aria-label="Remove query rule"
                      className="p-1.5 rounded-md border border-slate-800 bg-slate-900 hover:bg-rose-950/60 hover:border-rose-800 text-slate-400 hover:text-rose-300 transition-colors cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                );
              })}
            </div>
          )}

          {/* Live Compiled Filter Expression + Cross-Push Indicator Correlation Strip */}
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-[11px] font-mono">
            <div className="truncate text-slate-400">
              Expression:{' '}
              <code className="text-cyan-300">{compiledQueryString}</code>
            </div>
            <div className="text-slate-400 tabular-nums shrink-0">
              Correlated: <span className="text-slate-100">{filteredEvents.length}</span> pushes ·{' '}
              <span className="text-cyan-300">{correlationSummary.uniqueIndicators}</span> IOCs ·{' '}
              <span className="text-emerald-400">{correlationSummary.uniqueHosts}</span> servers
            </div>
          </div>

          {correlationSummary.clusters.length > 0 && (
            <div className="pt-2 border-t border-slate-800/80 space-y-1.5">
              <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                <span className="inline-flex items-center gap-1.5 text-slate-300">
                  <GitBranch className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  <span>Top Correlated Indicators Across Push Frames (click to pivot)</span>
                </span>
                {activeCorrelationIndicator && (
                  <button
                    type="button"
                    onClick={() => setActiveCorrelationIndicator(null)}
                    className="text-cyan-300 hover:text-cyan-200 cursor-pointer"
                  >
                    Clear pivot ({activeCorrelationIndicator})
                  </button>
                )}
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
                {correlationSummary.clusters.map((cluster) => {
                  const isSelected = activeCorrelationIndicator === cluster.indicatorValue;
                  return (
                    <button
                      key={cluster.indicatorValue}
                      type="button"
                      onClick={() =>
                        setActiveCorrelationIndicator(isSelected ? null : cluster.indicatorValue)
                      }
                      className={`text-left rounded-lg border px-3 py-2 text-[11px] font-mono transition-colors cursor-pointer ${
                        isSelected
                          ? 'border-cyan-500 bg-cyan-950/50 text-slate-100'
                          : 'border-slate-800 bg-slate-900/70 hover:bg-slate-800/70 text-slate-300'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-100 truncate">
                          {cluster.indicatorValue}
                        </span>
                        <span className="text-emerald-400 tabular-nums shrink-0">
                          {cluster.occurrences}× · {cluster.maxConfidence}%
                        </span>
                      </div>
                      <div className="text-[10px] text-slate-400 truncate mt-0.5 tabular-nums">
                        {cluster.indicatorType} · {cluster.severity} · {cluster.hosts.size} server(s)
                        {cluster.cves.size > 0
                          ? ` · ${Array.from(cluster.cves).slice(0, 2).join(', ')}`
                          : ''}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Push Latency & IOC Volume Telemetry Bar + p95 Line Sparkline */}
      <div className="px-5 py-3.5 border-b border-slate-800 bg-slate-950/35">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400 mb-2">
          <span className="inline-flex items-center gap-1.5 text-slate-300">
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
            <span>Push Latency &amp; Delivery Profile (Latest {chartPoints.recent.length} Matched Frames)</span>
          </span>
          <span className="tabular-nums text-slate-500">
            Peak {chartPoints.maxLatency} ms · p95 {chartPoints.p95} ms · Emerald: Delivered · Cyan: Archive · Amber: Fallback
          </span>
        </div>
        <div className="w-full h-20">
          <svg
            viewBox="0 0 600 76"
            preserveAspectRatio="none"
            className="w-full h-full"
            role="img"
            aria-label="STIX/TAXII push latency telemetry bar and p95 trend chart"
          >
            <defs>
              <linearGradient id="taxiiLatencyAreaGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.24" />
                <stop offset="100%" stopColor="#22d3ee" stopOpacity="0.01" />
              </linearGradient>
            </defs>
            <line x1="0" y1="70" x2="600" y2="70" stroke="rgba(148,163,184,0.22)" strokeWidth="1" />
            <line x1="0" y1="36" x2="600" y2="36" stroke="rgba(148,163,184,0.12)" strokeDasharray="3 3" strokeWidth="1" />
            {chartPoints.p95 > 0 && (
              <line
                x1="0"
                y1={70 - Math.round((chartPoints.p95 / chartPoints.maxLatency) * 58)}
                x2="600"
                y2={70 - Math.round((chartPoints.p95 / chartPoints.maxLatency) * 58)}
                stroke="rgba(245,158,11,0.55)"
                strokeDasharray="4 3"
                strokeWidth="1"
              />
            )}
            {chartPoints.recent.length > 1 && (
              <polyline
                fill="none"
                stroke="#38bdf8"
                strokeWidth="1.5"
                strokeOpacity="0.7"
                points={chartPoints.recent
                  .map((ev, idx) => {
                    const slotW = 600 / Math.max(1, chartPoints.recent.length);
                    const cx = idx * slotW + slotW / 2;
                    const cy = 70 - Math.max(6, Math.round((ev.latencyMs / chartPoints.maxLatency) * 58));
                    return `${cx.toFixed(1)},${cy.toFixed(1)}`;
                  })
                  .join(' ')}
              />
            )}
            {chartPoints.recent.map((ev, idx) => {
              const slotW = 600 / Math.max(1, chartPoints.recent.length);
              const barW = Math.max(8, Math.min(24, slotW * 0.56));
              const x = idx * slotW + (slotW - barW) / 2;
              const h = Math.max(6, Math.round((ev.latencyMs / chartPoints.maxLatency) * 58));
              const y = 70 - h;
              const fill =
                ev.status === 'DELIVERED'
                  ? '#10b981'
                  : ev.status === 'REMOTE_ERROR'
                    ? '#f59e0b'
                    : '#22d3ee';
              return (
                <g key={ev.eventId}>
                  <rect
                    x={x}
                    y={y}
                    width={barW}
                    height={h}
                    rx="2"
                    fill={fill}
                    opacity={expandedEventId === ev.eventId ? 1 : 0.72}
                    className="cursor-pointer transition-opacity"
                    onClick={() => setExpandedEventId(ev.eventId)}
                  >
                    <title>
                      {ev.runId} · {ev.targetHost} · {ev.latencyMs}ms · {ev.indicatorCount} IOCs ({ev.status})
                    </title>
                  </rect>
                </g>
              );
            })}
          </svg>
        </div>
      </div>

      {/* Quick Filter Toolbar */}
      <div className="px-5 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search host, indicator, CVE, run ID, digest..."
              aria-label="Search STIX/TAXII push telemetry feed"
              className="rounded-lg border border-slate-800 bg-slate-950 pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:border-cyan-500 focus:outline-none w-64"
            />
          </div>

          <div className="inline-flex items-center rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-[11px] font-mono">
            {(
              [
                { id: 'ALL', label: 'All Status' },
                { id: 'DELIVERED', label: 'Delivered' },
                { id: 'SIGNED_ARCHIVE', label: 'Archive' },
                { id: 'REMOTE_ERROR', label: 'Fallback' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setStatusFilter(tab.id)}
                className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  statusFilter === tab.id
                    ? 'bg-slate-800 text-slate-100 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <select
            value={protocolFilter}
            onChange={(e) => setProtocolFilter(e.target.value as 'ALL' | ScheduledExportFormat)}
            aria-label="Filter telemetry by STIX/TAXII protocol"
            className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:border-cyan-500 focus:outline-none"
          >
            <option value="ALL">All Protocols</option>
            <option value="TAXII_21_ENVELOPE">TAXII 2.1 Push</option>
            <option value="STIX_21_BUNDLE">STIX 2.1 Bundle</option>
            <option value="MISP_EVENT">MISP 2.4 JSON</option>
          </select>
        </div>

        <div className="text-[11px] font-mono text-slate-500 tabular-nums">
          Showing {filteredEvents.length} of {events.length} telemetry frames
        </div>
      </div>

      {/* Live Telemetry Stream Table */}
      <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead className="sticky top-0 z-10 bg-slate-950 border-b border-slate-800 text-[11px] font-mono text-slate-400">
            <tr>
              <th className="py-2.5 px-3 w-8"></th>
              <th className="py-2.5 px-3 font-medium">Timestamp</th>
              <th className="py-2.5 px-3 font-medium">Destination TAXII/STIX Server</th>
              <th className="py-2.5 px-3 font-medium">Protocol &amp; Collection</th>
              <th className="py-2.5 px-3 font-medium text-right">Verified IOCs</th>
              <th className="py-2.5 px-3 font-medium text-right">Latency / Attempts</th>
              <th className="py-2.5 px-3 font-medium text-right">Outcome</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/75 font-mono">
            {loading && filteredEvents.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-8 text-center text-slate-400 font-sans">
                  Connecting to live STIX/TAXII 2.1 push telemetry stream…
                </td>
              </tr>
            ) : filteredEvents.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-8 text-center text-slate-400 font-sans">
                  No verified indicator push frames match your current correlation query.
                </td>
              </tr>
            ) : (
              filteredEvents.map((ev) => {
                const isExpanded = expandedEventId === ev.eventId;
                const statusColor =
                  ev.status === 'DELIVERED'
                    ? 'text-emerald-400'
                    : ev.status === 'REMOTE_ERROR'
                      ? 'text-amber-300'
                      : 'text-cyan-300';
                return (
                  <React.Fragment key={ev.eventId}>
                    <tr
                      onClick={() => setExpandedEventId(isExpanded ? null : ev.eventId)}
                      className="taxii-telemetry-row hover:bg-slate-800/50 transition-colors cursor-pointer"
                    >
                      <td className="py-2.5 px-3 text-slate-500">
                        {isExpanded ? (
                          <ChevronDown className="w-3.5 h-3.5" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5" />
                        )}
                      </td>
                      <td className="py-2.5 px-3 text-slate-300 tabular-nums whitespace-nowrap">
                        <div>{formatUtcTime(ev.timestampUtc)}</div>
                        <div className="text-[10px] text-slate-500">{ev.runId}</div>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="text-slate-100 font-semibold font-sans truncate max-w-xs">
                          {ev.scheduleName}
                        </div>
                        <div className="text-[11px] text-slate-400 truncate max-w-xs">
                          {ev.targetHost} · {ev.tlpMarking}
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="text-cyan-300 font-semibold">
                          {PROTOCOL_SHORT[ev.protocol]}
                        </div>
                        <div className="text-[10px] text-slate-500 truncate max-w-[180px]">
                          {ev.collectionId}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-right tabular-nums text-slate-200 whitespace-nowrap">
                        <div>{ev.indicatorCount} IOCs</div>
                        <div className="text-[10px] text-slate-500">
                          {(ev.payloadSizeBytes / 1024).toFixed(1)} KB
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-right tabular-nums text-slate-300 whitespace-nowrap">
                        <div>{ev.latencyMs} ms</div>
                        <div className="text-[10px] text-slate-500">
                          {ev.attempts} attempt{ev.attempts === 1 ? '' : 's'} · {ev.digestAlgorithm}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-right whitespace-nowrap">
                        <div className={`font-semibold ${statusColor}`}>
                          {ev.status === 'DELIVERED'
                            ? 'DELIVERED'
                            : ev.status === 'REMOTE_ERROR'
                              ? 'ARCHIVE FALLBACK'
                              : 'SIGNED ARCHIVE'}
                        </div>
                        <div className="text-[10px] text-slate-500">
                          {ev.httpStatus ? `HTTP ${ev.httpStatus}` : ev.deliveryMode === 'LIVE_HTTPS_PUSH' ? 'HTTPS Guard' : 'Offline Vault'}
                        </div>
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr className="bg-slate-950/85">
                        <td colSpan={7} className="px-6 py-3.5 text-[11px] space-y-3">
                          <div className="flex flex-wrap items-center justify-between gap-2 text-slate-300 font-sans">
                            <span className="inline-flex items-center gap-1.5">
                              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                              <span>{ev.message}</span>
                            </span>
                            <span className="font-mono text-[10px] text-slate-400">
                              DNS Guard: {ev.dnsGuardPassed ? 'PUBLIC_HTTPS_VERIFIED' : 'BLOCKED'} · Media-Type: {ev.mediaType}
                            </span>
                          </div>

                          <div className="grid grid-cols-1 lg:grid-cols-2 gap-2 text-[10px] text-slate-400 border-t border-slate-800/80 pt-2">
                            <div className="truncate" title={ev.targetEndpoint}>
                              Endpoint: <span className="text-slate-200">{ev.targetEndpoint}</span>
                            </div>
                            <div className="truncate" title={ev.sha256Digest}>
                              X-AegisCore-Digest-SHA256:{' '}
                              <span className="text-cyan-300">{ev.sha256Digest}</span>
                            </div>
                            <div className="truncate lg:col-span-2" title={ev.sha512Digest}>
                              X-AegisCore-Digest-SHA512:{' '}
                              <span className="text-fuchsia-300">{ev.sha512Digest}</span>
                            </div>
                          </div>

                          {ev.indicatorsSample.length > 0 && (
                            <div className="space-y-1.5 border-t border-slate-800/80 pt-2">
                              <div className="text-[10px] font-mono text-slate-400">
                                Verified Indicators Included in Push Frame ({ev.indicatorsSample.length} previewed of {ev.indicatorCount})
                              </div>
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5">
                                {ev.indicatorsSample.map((ioc, i) => (
                                  <button
                                    key={`${ev.eventId}-ioc-${i}`}
                                    type="button"
                                    onClick={() =>
                                      setActiveCorrelationIndicator(
                                        activeCorrelationIndicator === ioc.indicatorValue
                                          ? null
                                          : ioc.indicatorValue
                                      )
                                    }
                                    className={`text-left flex items-center justify-between gap-2 rounded border px-2.5 py-1.5 text-[11px] transition-colors cursor-pointer ${
                                      activeCorrelationIndicator === ioc.indicatorValue
                                        ? 'border-cyan-500 bg-cyan-950/50'
                                        : 'border-slate-800 bg-slate-900/75 hover:border-slate-700'
                                    }`}
                                    title="Click to correlate all telemetry pushes containing this indicator"
                                  >
                                    <div className="min-w-0">
                                      <div className="text-slate-100 truncate font-semibold">
                                        {ioc.indicatorValue}
                                      </div>
                                      <div className="text-[10px] text-slate-400 truncate">
                                        {ioc.indicatorType} · {ioc.severity} · {ioc.sourceName}
                                        {ioc.cveId ? ` · ${ioc.cveId}` : ''}
                                      </div>
                                    </div>
                                    <span className="text-emerald-400 font-semibold tabular-nums shrink-0">
                                      {ioc.confidence}%
                                    </span>
                                  </button>
                                ))}
                              </div>
                            </div>
                          )}
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};

export default StixTaxiiLiveTelemetryViewer;
