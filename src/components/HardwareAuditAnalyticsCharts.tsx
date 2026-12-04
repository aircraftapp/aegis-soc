import React, { useState, useMemo } from 'react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  BarChart,
  Bar,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import {
  TrendingUp,
  CalendarClock,
  AlertTriangle,
  ShieldCheck,
  ArrowUpRight,
  Clock,
  HardDrive,
  BellRing,
  CheckCircle2,
  Filter,
} from 'lucide-react';
import { FirewallAssetLifecycle } from '../types/security';
import { RackApplianceRecord } from './PhysicalHardwareAuditView';

interface HardwareAuditAnalyticsChartsProps {
  appliances: RackApplianceRecord[];
  lifecycleAssets: FirewallAssetLifecycle[];
  selectedApplianceId: string;
  onSelectAppliance: (applianceId: string) => void;
  onNotifyProcurement?: (targetScope: string, rackLocation: string, summary: string) => void;
}

export type WarrantyTier =
  | 'Active Warranty'
  | 'Extended Support'
  | 'Approaching EOL'
  | 'Warranty ≤90d'
  | 'Warranty Expired';

export const WARRANTY_WARNING_WINDOW_DAYS = 90;
const REFERENCE_DATE_MS = Date.parse('2026-12-02T00:00:00Z');

export interface ModelSeriesConfig {
  key: string;
  label: string;
  shortLabel: string;
  color: string;
  matchPattern: string;
  baseQuarterlyCves: number[];
  kevHistoryCount: number;
  decommissionPriority: 'Immediate' | 'High' | 'Monitor' | 'Retain';
}

export const QUARTERS_24M = [
  'Q1 2025',
  'Q2 2025',
  'Q3 2025',
  'Q4 2025',
  'Q1 2026',
  'Q2 2026',
  'Q3 2026',
  'Q4 2026',
];

export const MODEL_SERIES: ModelSeriesConfig[] = [
  {
    key: 'cisco_4225',
    label: 'Cisco Secure Firewall 4225 (1U)',
    shortLabel: 'Cisco 4225',
    color: '#f43f5e',
    matchPattern: 'cisco',
    baseQuarterlyCves: [3, 4, 5, 6, 7, 8, 9, 1],
    kevHistoryCount: 4,
    decommissionPriority: 'Immediate',
  },
  {
    key: 'paloalto_5450',
    label: 'PA-5450 Modular Chassis (4U)',
    shortLabel: 'Palo Alto PA-5450',
    color: '#f59e0b',
    matchPattern: 'palo',
    baseQuarterlyCves: [2, 3, 2, 4, 5, 4, 6, 2],
    kevHistoryCount: 3,
    decommissionPriority: 'High',
  },
  {
    key: 'fortigate_3000f',
    label: 'FortiGate 3000F (2U NP7)',
    shortLabel: 'FortiGate 3000F',
    color: '#a855f7',
    matchPattern: 'forti',
    baseQuarterlyCves: [4, 3, 4, 5, 4, 5, 5, 2],
    kevHistoryCount: 3,
    decommissionPriority: 'High',
  },
  {
    key: 'bullsequana_2u',
    label: 'BullSequana Edge 2U BMC',
    shortLabel: 'BullSequana 2U',
    color: '#38bdf8',
    matchPattern: 'bull',
    baseQuarterlyCves: [1, 1, 2, 2, 1, 2, 3, 1],
    kevHistoryCount: 0,
    decommissionPriority: 'Monitor',
  },
  {
    key: 'stormshield_sn6100',
    label: 'Stormshield SN6100 (ANSSI)',
    shortLabel: 'Stormshield SN6100',
    color: '#10b981',
    matchPattern: 'stormshield',
    baseQuarterlyCves: [1, 0, 1, 0, 1, 0, 0, 0],
    kevHistoryCount: 0,
    decommissionPriority: 'Retain',
  },
  {
    key: 'openbsd_supermicro',
    label: 'Supermicro SYS-111C-NR (OpenBSD)',
    shortLabel: 'Supermicro OpenBSD',
    color: '#22d3ee',
    matchPattern: 'openbsd',
    baseQuarterlyCves: [0, 1, 0, 0, 1, 0, 0, 0],
    kevHistoryCount: 0,
    decommissionPriority: 'Retain',
  },
];

export interface LifecycleChartEntry {
  id: string;
  hostname: string;
  shortName: string;
  hardwareModel: string;
  vendor: string;
  rackLocation: string;
  warrantyStatus: WarrantyTier;
  monthsUntilEol: number;
  daysUntilEol: number;
  daysUntilWarrantyExpiry: number;
  warrantyExpiryAlert: 'EXPIRED' | 'WARNING_90D' | 'OK';
  eosDate: string;
  eolDate: string;
  warrantyExpiryDate: string;
  replacementQuarter: string;
  activeCves: number;
  barColor: string;
}

function getWarrantyColor(tier: WarrantyTier): string {
  switch (tier) {
    case 'Warranty Expired':
      return '#f43f5e';
    case 'Warranty ≤90d':
      return '#f97316';
    case 'Approaching EOL':
      return '#eab308';
    case 'Extended Support':
      return '#38bdf8';
    case 'Active Warranty':
      return '#10b981';
  }
}

function computeDaysUntilIsoDate(isoDate: string): number {
  const parsed = Date.parse(`${isoDate}T00:00:00Z`);
  if (Number.isNaN(parsed)) return 365;
  return Math.round((parsed - REFERENCE_DATE_MS) / 86_400_000);
}

export function deriveLifecycleSchedule(
  appliance: RackApplianceRecord,
  matchedLifecycle?: FirewallAssetLifecycle
): LifecycleChartEntry {
  const activeCves = appliance.sbomComponents.reduce((acc, c) => acc + c.cves.length, 0);
  const lower = `${appliance.hostname} ${appliance.hardwareModel} ${appliance.vendor}`.toLowerCase();

  let daysUntilEol = matchedLifecycle?.daysUntilEol ?? 720;
  let eosDate = matchedLifecycle?.eosDate ?? '2028-06-30';
  let eolDate = matchedLifecycle?.eolDate ?? '2029-06-30';
  let warrantyExpiryDate = '2028-12-31';

  if (lower.includes('cisco')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 68;
    eosDate = matchedLifecycle?.eosDate ?? '2026-08-31';
    eolDate = matchedLifecycle?.eolDate ?? '2027-02-08';
    warrantyExpiryDate = '2026-11-15'; // Expired (-17d)
  } else if (lower.includes('bull')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 142;
    eosDate = matchedLifecycle?.eosDate ?? '2027-01-24';
    eolDate = matchedLifecycle?.eolDate ?? '2027-04-23';
    warrantyExpiryDate = '2027-01-24'; // 53 days remaining (≤90d renewal alert)
  } else if (lower.includes('forti')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 148;
    eosDate = matchedLifecycle?.eosDate ?? '2027-02-12';
    eolDate = matchedLifecycle?.eolDate ?? '2027-04-30';
    warrantyExpiryDate = '2027-02-12'; // 72 days remaining (≤90d renewal alert)
  } else if (lower.includes('palo')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 245;
    eosDate = matchedLifecycle?.eosDate ?? '2027-02-26';
    eolDate = matchedLifecycle?.eolDate ?? '2027-08-05';
    warrantyExpiryDate = '2027-02-26'; // 86 days remaining (≤90d renewal alert)
  } else if (lower.includes('thales') || lower.includes('hsm')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 1120;
    eosDate = matchedLifecycle?.eosDate ?? '2029-06-30';
    eolDate = matchedLifecycle?.eolDate ?? '2029-12-31';
    warrantyExpiryDate = '2029-12-31';
  } else if (lower.includes('stormshield')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 980;
    eosDate = matchedLifecycle?.eosDate ?? '2029-02-28';
    eolDate = matchedLifecycle?.eolDate ?? '2029-08-10';
    warrantyExpiryDate = '2029-06-30';
  } else if (lower.includes('checkpoint')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 640;
    eosDate = matchedLifecycle?.eosDate ?? '2028-03-31';
    eolDate = matchedLifecycle?.eolDate ?? '2028-09-05';
    warrantyExpiryDate = '2028-06-30';
  } else if (lower.includes('opnsense')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 510;
    eosDate = matchedLifecycle?.eosDate ?? '2027-11-30';
    eolDate = matchedLifecycle?.eolDate ?? '2028-04-28';
    warrantyExpiryDate = '2028-03-31';
  } else if (lower.includes('cilium') || lower.includes('hpe')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 890;
    eosDate = matchedLifecycle?.eosDate ?? '2028-11-30';
    eolDate = matchedLifecycle?.eolDate ?? '2029-05-12';
    warrantyExpiryDate = '2029-05-01';
  } else if (lower.includes('freebsd') || lower.includes('netgate')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 174;
    eosDate = matchedLifecycle?.eosDate ?? '2027-05-15';
    eolDate = matchedLifecycle?.eolDate ?? '2027-05-25';
    warrantyExpiryDate = '2027-05-15'; // 164 days remaining (Approaching EOL)
  } else {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 840;
    eosDate = matchedLifecycle?.eosDate ?? '2028-09-30';
    eolDate = matchedLifecycle?.eolDate ?? '2029-03-22';
    warrantyExpiryDate = matchedLifecycle?.eosDate ?? '2029-01-31';
  }

  const daysUntilWarrantyExpiry = computeDaysUntilIsoDate(warrantyExpiryDate);

  let warrantyExpiryAlert: 'EXPIRED' | 'WARNING_90D' | 'OK' = 'OK';
  let warrantyStatus: WarrantyTier;

  if (daysUntilWarrantyExpiry <= 0 || appliance.status === 'HASH_DRIFT') {
    warrantyExpiryAlert = 'EXPIRED';
    warrantyStatus = 'Warranty Expired';
  } else if (daysUntilWarrantyExpiry <= WARRANTY_WARNING_WINDOW_DAYS) {
    warrantyExpiryAlert = 'WARNING_90D';
    warrantyStatus = 'Warranty ≤90d';
  } else if (daysUntilEol <= 180) {
    warrantyStatus = 'Approaching EOL';
  } else if (daysUntilEol <= 480) {
    warrantyStatus = 'Extended Support';
  } else {
    warrantyStatus = 'Active Warranty';
  }

  const monthsUntilEol = Math.max(1, Math.round(daysUntilEol / 30));

  let replacementQuarter = 'Q4 2028+';
  if (daysUntilEol <= 90 || warrantyExpiryAlert === 'EXPIRED') {
    replacementQuarter = 'Q1 2027 (Urgent)';
  } else if (warrantyExpiryAlert === 'WARNING_90D') {
    replacementQuarter = 'Q1 2027 (Renew ≤90d)';
  } else if (daysUntilEol <= 180) {
    replacementQuarter = 'Q2 2027';
  } else if (daysUntilEol <= 365) {
    replacementQuarter = 'Q3 2027';
  } else if (daysUntilEol <= 540) {
    replacementQuarter = 'Q1 2028';
  } else if (daysUntilEol <= 760) {
    replacementQuarter = 'Q3 2028';
  } else {
    replacementQuarter = 'Q2 2029';
  }

  const shortName =
    appliance.hostname.length > 18
      ? `${appliance.hostname.slice(0, 16)}…`
      : appliance.hostname;

  return {
    id: appliance.id,
    hostname: appliance.hostname,
    shortName,
    hardwareModel: appliance.hardwareModel,
    vendor: appliance.vendor,
    rackLocation: `${appliance.datacenterCage} · ${appliance.rackUnit}`,
    warrantyStatus,
    monthsUntilEol,
    daysUntilEol,
    daysUntilWarrantyExpiry,
    warrantyExpiryAlert,
    eosDate,
    eolDate,
    warrantyExpiryDate,
    replacementQuarter,
    activeCves,
    barColor: getWarrantyColor(warrantyStatus),
  };
}

export const HardwareAuditAnalyticsCharts: React.FC<HardwareAuditAnalyticsChartsProps> = ({
  appliances,
  lifecycleAssets,
  selectedApplianceId,
  onSelectAppliance,
  onNotifyProcurement,
}) => {
  const [trendRange, setTrendRange] = useState<'6M' | '12M' | '24M'>('24M');
  const [cumulativeMode, setCumulativeMode] = useState<boolean>(false);
  const [visibleModels, setVisibleModels] = useState<Record<string, boolean>>(() =>
    MODEL_SERIES.reduce((acc, m) => ({ ...acc, [m.key]: true }), {} as Record<string, boolean>)
  );

  const [warrantyFilter, setWarrantyFilter] = useState<
    'ALL' | 'WARNING_90D' | 'AT_RISK' | 'EXTENDED' | 'ACTIVE'
  >('ALL');
  const [lifecycleSort, setLifecycleSort] = useState<'WARRANTY_ASC' | 'EOL_ASC' | 'CVE_DESC'>(
    'WARRANTY_ASC'
  );
  const [notifiedProcurementMap, setNotifiedProcurementMap] = useState<
    Record<string, { ticketId: string; sentAt: string }>
  >({});

  // Build Firmware Vulnerability Trend dataset dynamically anchored to live appliance CVE counts in Q4 2026
  const trendData = useMemo(() => {
    const liveCountsByModel: Record<string, number> = {};
    MODEL_SERIES.forEach((series) => {
      const matched = appliances.filter((a) =>
        `${a.hostname} ${a.hardwareModel} ${a.vendor}`.toLowerCase().includes(series.matchPattern)
      );
      if (matched.length > 0) {
        liveCountsByModel[series.key] = matched.reduce(
          (sum, a) => sum + a.sbomComponents.reduce((s, c) => s + c.cves.length, 0),
          0
        );
      } else {
        liveCountsByModel[series.key] = series.baseQuarterlyCves[series.baseQuarterlyCves.length - 1];
      }
    });

    const runningTotals: Record<string, number> = {};
    MODEL_SERIES.forEach((m) => {
      runningTotals[m.key] = 0;
    });

    const fullSeries = QUARTERS_24M.map((quarter, qIdx) => {
      const row: Record<string, string | number> = { quarter };
      MODEL_SERIES.forEach((series) => {
        const isLatest = qIdx === QUARTERS_24M.length - 1;
        const val = isLatest ? liveCountsByModel[series.key] : series.baseQuarterlyCves[qIdx];
        runningTotals[series.key] += val;
        row[series.key] = cumulativeMode ? runningTotals[series.key] : val;
      });
      return row;
    });

    if (trendRange === '6M') return fullSeries.slice(-3);
    if (trendRange === '12M') return fullSeries.slice(-4);
    return fullSeries;
  }, [appliances, trendRange, cumulativeMode]);

  // Decommissioning priority summary derived from CVE history + live state
  const decommissionRankings = useMemo(() => {
    return MODEL_SERIES.map((series) => {
      const matchedAppliance = appliances.find((a) =>
        `${a.hostname} ${a.hardwareModel} ${a.vendor}`.toLowerCase().includes(series.matchPattern)
      );
      const currentOpenCves = matchedAppliance
        ? matchedAppliance.sbomComponents.reduce((s, c) => s + c.cves.length, 0)
        : 0;
      const total24mCves =
        series.baseQuarterlyCves.slice(0, -1).reduce((a, b) => a + b, 0) + currentOpenCves;
      return {
        ...series,
        matchedApplianceId: matchedAppliance?.id,
        matchedHostname: matchedAppliance?.hostname || series.shortLabel,
        currentOpenCves,
        total24mCves,
      };
    })
      .sort((a, b) => b.total24mCves - a.total24mCves)
      .slice(0, 4);
  }, [appliances]);

  // Build Lifecycle Status dataset across all rack appliances
  const allLifecycleEntries = useMemo(() => {
    return appliances.map((appliance) => {
      const matched = lifecycleAssets.find(
        (la) =>
          la.id === appliance.linkedLifecycleId ||
          la.nodeName.toLowerCase() === appliance.hostname.toLowerCase()
      );
      return deriveLifecycleSchedule(appliance, matched);
    });
  }, [appliances, lifecycleAssets]);

  const lifecycleSummary = useMemo(() => {
    return {
      expired: allLifecycleEntries.filter((e) => e.warrantyStatus === 'Warranty Expired').length,
      warning90d: allLifecycleEntries.filter((e) => e.warrantyStatus === 'Warranty ≤90d').length,
      approaching: allLifecycleEntries.filter((e) => e.warrantyStatus === 'Approaching EOL').length,
      extended: allLifecycleEntries.filter((e) => e.warrantyStatus === 'Extended Support').length,
      active: allLifecycleEntries.filter((e) => e.warrantyStatus === 'Active Warranty').length,
    };
  }, [allLifecycleEntries]);

  const warrantyWarningEntries = useMemo(() => {
    return allLifecycleEntries
      .filter((e) => e.warrantyExpiryAlert === 'WARNING_90D' || e.warrantyExpiryAlert === 'EXPIRED')
      .sort((a, b) => a.daysUntilWarrantyExpiry - b.daysUntilWarrantyExpiry);
  }, [allLifecycleEntries]);

  const unnotifiedWarningCount = useMemo(
    () => warrantyWarningEntries.filter((e) => !notifiedProcurementMap[e.id]).length,
    [warrantyWarningEntries, notifiedProcurementMap]
  );

  const handleAlertProcurementSingle = (entry: LifecycleChartEntry) => {
    const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
    const ticketId = `PROC-${entry.hostname.slice(0, 6).toUpperCase()}-${String(
      Math.max(1, Math.abs(entry.daysUntilWarrantyExpiry))
    ).padStart(2, '0')}`;
    setNotifiedProcurementMap((prev) => ({
      ...prev,
      [entry.id]: { ticketId, sentAt: nowUtc },
    }));
    onNotifyProcurement?.(
      entry.hostname,
      entry.rackLocation,
      `Lifecycle Expiry Warning (${ticketId}): Support warranty ${
        entry.daysUntilWarrantyExpiry <= 0
          ? `expired ${Math.abs(entry.daysUntilWarrantyExpiry)}d ago (${entry.warrantyExpiryDate})`
          : `expires in ${entry.daysUntilWarrantyExpiry}d (${entry.warrantyExpiryDate})`
      }. Procurement renewal request dispatched for ${entry.vendor} ${entry.hardwareModel}.`
    );
  };

  const handleAlertProcurementAll = () => {
    const pending = warrantyWarningEntries.filter((e) => !notifiedProcurementMap[e.id]);
    if (pending.length === 0) return;
    const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
    const batchTicket = `PROC-REN-${new Date().toISOString().slice(2, 10).replace(/-/g, '')}`;
    const nextMap: Record<string, { ticketId: string; sentAt: string }> = {
      ...notifiedProcurementMap,
    };
    pending.forEach((entry, idx) => {
      nextMap[entry.id] = { ticketId: `${batchTicket}-${idx + 1}`, sentAt: nowUtc };
    });
    setNotifiedProcurementMap(nextMap);
    onNotifyProcurement?.(
      `PROCUREMENT RENEWAL BATCH (${pending.length} Units)`,
      'Equinix PA4 · Interxion MRS1/2 · Equinix FR5',
      `Dispatched ${batchTicket} renewal escalation to Procurement for ${pending
        .map((p) => `${p.hostname} (${p.daysUntilWarrantyExpiry <= 0 ? 'Expired' : `${p.daysUntilWarrantyExpiry}d`})`)
        .join(', ')}.`
    );
  };

  const filteredLifecycleEntries = useMemo(() => {
    const filtered = allLifecycleEntries.filter((e) => {
      if (warrantyFilter === 'WARNING_90D') {
        return e.warrantyExpiryAlert === 'WARNING_90D' || e.warrantyExpiryAlert === 'EXPIRED';
      }
      if (warrantyFilter === 'AT_RISK') {
        return (
          e.warrantyStatus === 'Warranty Expired' ||
          e.warrantyStatus === 'Warranty ≤90d' ||
          e.warrantyStatus === 'Approaching EOL'
        );
      }
      if (warrantyFilter === 'EXTENDED') return e.warrantyStatus === 'Extended Support';
      if (warrantyFilter === 'ACTIVE') return e.warrantyStatus === 'Active Warranty';
      return true;
    });

    return [...filtered].sort((a, b) => {
      if (lifecycleSort === 'CVE_DESC') {
        if (b.activeCves !== a.activeCves) return b.activeCves - a.activeCves;
        return a.daysUntilWarrantyExpiry - b.daysUntilWarrantyExpiry;
      }
      if (lifecycleSort === 'WARRANTY_ASC') {
        return a.daysUntilWarrantyExpiry - b.daysUntilWarrantyExpiry;
      }
      return a.daysUntilEol - b.daysUntilEol;
    });
  }, [allLifecycleEntries, warrantyFilter, lifecycleSort]);

  const toggleModelVisibility = (key: string) => {
    setVisibleModels((prev) => {
      const activeCount = Object.values(prev).filter(Boolean).length;
      if (prev[key] && activeCount <= 1) return prev;
      return { ...prev, [key]: !prev[key] };
    });
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
      {/* Chart 1: Firmware Vulnerability Trend per Hardware Model */}
      <section className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
        <div className="space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <TrendingUp className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                <span className="text-rose-400 font-semibold">Firmware Vulnerability Trend</span>
                <span aria-hidden="true">·</span>
                <span>CVEs per Hardware Model</span>
              </div>
              <h2 className="text-base font-bold text-slate-100">
                Historical CVE Velocity by Rack Hardware Model
              </h2>
              <p className="text-xs text-slate-400 leading-relaxed">
                Tracks recurring firmware advisories over time to prioritize decommissioning legacy appliances with high-risk firmware baselines.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 shrink-0">
              <div className="flex items-center bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-[11px] font-mono">
                {(['6M', '12M', '24M'] as const).map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => setTrendRange(r)}
                    className={`px-2 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                      trendRange === r
                        ? 'bg-slate-800 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {r}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={() => setCumulativeMode((prev) => !prev)}
                className={`px-2.5 py-1.5 rounded-lg border text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  cumulativeMode
                    ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-300'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {cumulativeMode ? 'Cumulative' : 'Per Quarter'}
              </button>
            </div>
          </div>

          {/* Interactive Model Toggle Bar */}
          <div className="flex flex-wrap items-center gap-1.5 pt-1">
            {MODEL_SERIES.map((series) => {
              const active = visibleModels[series.key];
              return (
                <button
                  key={series.key}
                  type="button"
                  onClick={() => toggleModelVisibility(series.key)}
                  className={`inline-flex items-center gap-1.5 px-2 py-1 rounded-md border text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
                    active
                      ? 'bg-slate-950 border-slate-700 text-slate-200'
                      : 'bg-slate-950/40 border-slate-800/70 text-slate-500 line-through'
                  }`}
                >
                  <span
                    className="w-2 h-2 rounded-xs shrink-0"
                    style={{ backgroundColor: active ? series.color : '#475569' }}
                    aria-hidden="true"
                  />
                  <span>{series.shortLabel}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Recharts Line Chart */}
        <div className="h-[260px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={trendData} margin={{ top: 10, right: 16, left: -12, bottom: 4 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis
                dataKey="quarter"
                stroke="#64748b"
                tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
              />
              <YAxis
                allowDecimals={false}
                stroke="#64748b"
                tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#020617',
                  borderColor: '#334155',
                  borderRadius: '0.5rem',
                  fontSize: '12px',
                  fontFamily: 'JetBrains Mono, monospace',
                }}
                labelStyle={{ color: '#e2e8f0', fontWeight: 700, marginBottom: '4px' }}
              />
              {MODEL_SERIES.map((series) =>
                visibleModels[series.key] ? (
                  <Line
                    key={series.key}
                    type="monotone"
                    dataKey={series.key}
                    name={series.shortLabel}
                    stroke={series.color}
                    strokeWidth={series.decommissionPriority === 'Immediate' ? 2.5 : 2}
                    dot={{ r: 3, strokeWidth: 1.5, fill: '#0f172a' }}
                    activeDot={{ r: 5 }}
                  />
                ) : null
              )}
            </LineChart>
          </ResponsiveContainer>
        </div>

        {/* Decommissioning Priority Ranking */}
        <div className="pt-3 border-t border-slate-800 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-200 flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
              Decommissioning Priority Queue (24-Month CVE Load)
            </span>
            <span className="text-[11px] font-mono text-slate-400">
              Click row to inspect SBOM
            </span>
          </div>
          <div className="divide-y divide-slate-800/80 border border-slate-800 rounded-lg bg-slate-950/60">
            {decommissionRankings.map((item) => (
              <button
                key={item.key}
                type="button"
                onClick={() => {
                  if (item.matchedApplianceId) onSelectAppliance(item.matchedApplianceId);
                }}
                className={`w-full px-3 py-2 flex items-center justify-between gap-2 text-xs text-left transition-colors cursor-pointer ${
                  item.matchedApplianceId === selectedApplianceId
                    ? 'bg-slate-800/70'
                    : 'hover:bg-slate-800/40'
                }`}
              >
                <div className="flex items-center gap-2 min-w-0">
                  <span
                    className="w-2 h-2 rounded-xs shrink-0"
                    style={{ backgroundColor: item.color }}
                    aria-hidden="true"
                  />
                  <span className="font-medium text-slate-200 truncate">{item.label}</span>
                </div>
                <div className="flex items-center gap-3 font-mono tabular-nums shrink-0 text-[11px]">
                  <span className="text-slate-400">{item.total24mCves} CVEs (24m)</span>
                  <span
                    className={`font-semibold ${
                      item.decommissionPriority === 'Immediate'
                        ? 'text-rose-400'
                        : item.decommissionPriority === 'High'
                        ? 'text-amber-400'
                        : 'text-sky-400'
                    }`}
                  >
                    {item.decommissionPriority}
                  </span>
                  <ArrowUpRight className="w-3.5 h-3.5 text-slate-500" />
                </div>
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* Chart 2: Lifecycle Status, Warranty & Replacement Timeline (Recharts) */}
      <section className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
        <div className="space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <CalendarClock className="w-3.5 h-3.5 text-orange-400 shrink-0" />
                <span className="text-orange-400 font-semibold">Lifecycle Status</span>
                <span aria-hidden="true">·</span>
                <span>90-Day Warranty Expiry Warning &amp; Replacement Schedule</span>
              </div>
              <h2 className="text-base font-bold text-slate-100">
                Rack Appliance Support Horizon &amp; Warranty Renewal Alerts
              </h2>
              <p className="text-xs text-slate-400 leading-relaxed">
                Months remaining until hardware End-of-Life (EOL) color-coded by support warranty tier. Orange bars highlight appliances whose support warranty expires within 90 days.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 shrink-0">
              <select
                value={warrantyFilter}
                onChange={(e) =>
                  setWarrantyFilter(
                    e.target.value as 'ALL' | 'WARNING_90D' | 'AT_RISK' | 'EXTENDED' | 'ACTIVE'
                  )
                }
                aria-label="Filter lifecycle chart by warranty tier"
                className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-[11px] text-slate-300 focus:outline-none focus:border-cyan-500/60"
              >
                <option value="ALL">All Warranty Tiers</option>
                <option value="WARNING_90D">Warranty ≤90d / Expired</option>
                <option value="AT_RISK">All At-Risk (&lt;6m EOL)</option>
                <option value="EXTENDED">Extended Support</option>
                <option value="ACTIVE">Active Warranty</option>
              </select>

              <button
                type="button"
                onClick={() =>
                  setLifecycleSort((prev) =>
                    prev === 'WARRANTY_ASC'
                      ? 'EOL_ASC'
                      : prev === 'EOL_ASC'
                      ? 'CVE_DESC'
                      : 'WARRANTY_ASC'
                  )
                }
                className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 hover:border-slate-700 text-[11px] text-slate-300 font-medium transition-colors cursor-pointer whitespace-nowrap"
              >
                Sort:{' '}
                {lifecycleSort === 'WARRANTY_ASC'
                  ? 'Soonest Warranty'
                  : lifecycleSort === 'EOL_ASC'
                  ? 'Soonest EOL'
                  : 'CVE Risk'}
              </button>
            </div>
          </div>

          {/* Lifecycle Expiry Warning Notification System (90-Day Support Warranty Alert) */}
          {warrantyWarningEntries.length > 0 && (
            <div className="rounded-lg border border-orange-500/35 bg-orange-950/25 p-3 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs">
                  <BellRing className="w-4 h-4 text-orange-400 shrink-0" />
                  <span className="font-semibold text-orange-200">
                    Lifecycle Expiry Warning: {lifecycleSummary.warning90d} Within 90d Warranty
                    {lifecycleSummary.expired > 0
                      ? ` · ${lifecycleSummary.expired} Expired`
                      : ''}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() =>
                      setWarrantyFilter((prev) => (prev === 'WARNING_90D' ? 'ALL' : 'WARNING_90D'))
                    }
                    className={`inline-flex items-center gap-1 px-2 py-1 rounded-md border text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
                      warrantyFilter === 'WARNING_90D'
                        ? 'bg-orange-500/20 border-orange-400/50 text-orange-200'
                        : 'bg-slate-950/70 border-slate-700 text-slate-300 hover:text-orange-200'
                    }`}
                  >
                    <Filter className="w-3 h-3" />
                    {warrantyFilter === 'WARNING_90D' ? 'Show All' : 'Isolate ≤90d'}
                  </button>
                  <button
                    type="button"
                    onClick={handleAlertProcurementAll}
                    disabled={unnotifiedWarningCount === 0}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-semibold transition-colors whitespace-nowrap ${
                      unnotifiedWarningCount === 0
                        ? 'bg-emerald-500/15 border border-emerald-500/35 text-emerald-300 cursor-default'
                        : 'bg-orange-500 hover:bg-orange-400 text-slate-950 cursor-pointer'
                    }`}
                  >
                    {unnotifiedWarningCount === 0 ? (
                      <>
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Procurement Alerted
                      </>
                    ) : (
                      <>
                        <BellRing className="w-3.5 h-3.5" />
                        Alert Procurement ({unnotifiedWarningCount})
                      </>
                    )}
                  </button>
                </div>
              </div>

              <div className="divide-y divide-orange-500/15 border border-orange-500/20 rounded-md bg-slate-950/70">
                {warrantyWarningEntries.map((item) => {
                  const notified = notifiedProcurementMap[item.id];
                  const isExpired = item.daysUntilWarrantyExpiry <= 0;
                  return (
                    <div
                      key={item.id}
                      className="px-2.5 py-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px]"
                    >
                      <button
                        type="button"
                        onClick={() => onSelectAppliance(item.id)}
                        className="flex items-center gap-2 min-w-0 text-left hover:text-cyan-300 transition-colors cursor-pointer"
                      >
                        <span
                          className="w-2 h-2 rounded-xs shrink-0"
                          style={{ backgroundColor: item.barColor }}
                          aria-hidden="true"
                        />
                        <span className="font-mono font-semibold text-slate-100 truncate">
                          {item.hostname}
                        </span>
                        <span className="text-slate-400 truncate hidden sm:inline">
                          {item.hardwareModel}
                        </span>
                      </button>

                      <div className="flex items-center gap-2.5 font-mono tabular-nums shrink-0">
                        <span
                          className={
                            isExpired
                              ? 'text-rose-400 font-semibold'
                              : 'text-orange-300 font-semibold'
                          }
                        >
                          {isExpired
                            ? `Expired ${Math.abs(item.daysUntilWarrantyExpiry)}d ago`
                            : `${item.daysUntilWarrantyExpiry}d left`}
                        </span>
                        <span className="text-slate-500 hidden md:inline">
                          ({item.warrantyExpiryDate})
                        </span>
                        {notified ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                            <CheckCircle2 className="w-3 h-3" />
                            {notified.ticketId}
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => handleAlertProcurementSingle(item)}
                            className="px-2 py-0.5 rounded bg-orange-500/15 hover:bg-orange-500/30 border border-orange-500/40 text-orange-200 font-sans font-medium transition-colors cursor-pointer"
                          >
                            Notify Renewal
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Unboxed Warranty Tier Summary Strip */}
          <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1.5 text-xs font-mono tabular-nums pt-0.5">
            <span className="inline-flex items-center gap-1.5 text-rose-400 font-semibold">
              <span className="w-2 h-2 rounded-xs bg-rose-500" aria-hidden="true" />
              Expired: {lifecycleSummary.expired}
            </span>
            <span className="inline-flex items-center gap-1.5 text-orange-400 font-semibold">
              <span className="w-2 h-2 rounded-xs bg-orange-500" aria-hidden="true" />
              Warranty ≤90d: {lifecycleSummary.warning90d}
            </span>
            <span className="inline-flex items-center gap-1.5 text-yellow-400">
              <span className="w-2 h-2 rounded-xs bg-yellow-500" aria-hidden="true" />
              &lt;6m EOL: {lifecycleSummary.approaching}
            </span>
            <span className="inline-flex items-center gap-1.5 text-sky-400">
              <span className="w-2 h-2 rounded-xs bg-sky-400" aria-hidden="true" />
              Extended: {lifecycleSummary.extended}
            </span>
            <span className="inline-flex items-center gap-1.5 text-emerald-400">
              <span className="w-2 h-2 rounded-xs bg-emerald-500" aria-hidden="true" />
              Active: {lifecycleSummary.active}
            </span>
          </div>
        </div>

        {/* Recharts Horizontal Bar Chart for Deprecation & Replacement Schedule */}
        <div className="h-[275px] w-full">
          {filteredLifecycleEntries.length > 0 ? (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={filteredLifecycleEntries}
                layout="vertical"
                margin={{ top: 14, right: 20, left: 6, bottom: 4 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                <XAxis
                  type="number"
                  stroke="#64748b"
                  unit="m"
                  tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                />
                <YAxis
                  type="category"
                  dataKey="shortName"
                  width={126}
                  stroke="#64748b"
                  tick={{ fill: '#cbd5e1', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                />
                <ReferenceLine
                  x={3}
                  stroke="#f97316"
                  strokeDasharray="3 3"
                  label={{
                    value: '90d Renewal',
                    position: 'top',
                    fill: '#fb923c',
                    fontSize: 10,
                    fontFamily: 'JetBrains Mono, monospace',
                  }}
                />
                <ReferenceLine
                  x={6}
                  stroke="#eab308"
                  strokeDasharray="4 4"
                  label={{
                    value: '6m Cutoff',
                    position: 'top',
                    fill: '#facc15',
                    fontSize: 10,
                    fontFamily: 'JetBrains Mono, monospace',
                  }}
                />
                <Tooltip
                  cursor={{ fill: 'rgba(51, 65, 85, 0.25)' }}
                  content={({ active, payload }) => {
                    if (!active || !payload || !payload.length) return null;
                    const entry = payload[0].payload as LifecycleChartEntry;
                    return (
                      <div className="bg-slate-950 border border-slate-700 rounded-lg p-3 text-xs space-y-1.5 shadow-xl max-w-[280px]">
                        <div className="font-bold text-slate-100 font-mono">{entry.hostname}</div>
                        <div className="text-slate-400 text-[11px]">{entry.hardwareModel}</div>
                        <div className="text-slate-500 font-mono text-[11px]">{entry.rackLocation}</div>
                        <div className="pt-1.5 border-t border-slate-800 space-y-1 font-mono text-[11px]">
                          <div className="flex justify-between gap-4">
                            <span className="text-slate-400">Warranty Tier:</span>
                            <span style={{ color: entry.barColor }} className="font-semibold">
                              {entry.warrantyStatus}
                            </span>
                          </div>
                          <div className="flex justify-between gap-4">
                            <span className="text-slate-400">Warranty Expiry:</span>
                            <span
                              className={`tabular-nums font-semibold ${
                                entry.warrantyExpiryAlert === 'EXPIRED'
                                  ? 'text-rose-400'
                                  : entry.warrantyExpiryAlert === 'WARNING_90D'
                                  ? 'text-orange-400'
                                  : 'text-slate-200'
                              }`}
                            >
                              {entry.warrantyExpiryDate} (
                              {entry.daysUntilWarrantyExpiry <= 0
                                ? `Expired ${Math.abs(entry.daysUntilWarrantyExpiry)}d`
                                : `${entry.daysUntilWarrantyExpiry}d left`}
                              )
                            </span>
                          </div>
                          <div className="flex justify-between gap-4">
                            <span className="text-slate-400">EOL Horizon:</span>
                            <span className="text-slate-200 tabular-nums">
                              {entry.monthsUntilEol} mo ({entry.daysUntilEol}d)
                            </span>
                          </div>
                          <div className="flex justify-between gap-4">
                            <span className="text-slate-400">EOS / EOL:</span>
                            <span className="text-slate-200 tabular-nums">
                              {entry.eosDate} / {entry.eolDate}
                            </span>
                          </div>
                          <div className="flex justify-between gap-4">
                            <span className="text-slate-400">Action Window:</span>
                            <span className="text-cyan-300 font-semibold">
                              {entry.replacementQuarter}
                            </span>
                          </div>
                        </div>
                      </div>
                    );
                  }}
                />
                <Bar
                  dataKey="monthsUntilEol"
                  name="Months to EOL"
                  radius={[0, 4, 4, 0]}
                  barSize={14}
                  onClick={(data) => {
                    if (data && typeof data.id === 'string') {
                      onSelectAppliance(data.id);
                    }
                  }}
                  className="cursor-pointer"
                >
                  {filteredLifecycleEntries.map((entry) => (
                    <Cell
                      key={entry.id}
                      fill={entry.barColor}
                      fillOpacity={
                        entry.id === selectedApplianceId ||
                        entry.warrantyExpiryAlert === 'WARNING_90D' ||
                        entry.warrantyExpiryAlert === 'EXPIRED'
                          ? 1
                          : 0.78
                      }
                      stroke={
                        entry.id === selectedApplianceId
                          ? '#f8fafc'
                          : entry.warrantyExpiryAlert === 'WARNING_90D'
                          ? '#fdba74'
                          : 'none'
                      }
                      strokeWidth={
                        entry.id === selectedApplianceId
                          ? 1.5
                          : entry.warrantyExpiryAlert === 'WARNING_90D'
                          ? 1
                          : 0
                      }
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <div className="h-full flex flex-col items-center justify-center text-xs text-slate-400 gap-2 border border-dashed border-slate-800 rounded-lg">
              <HardDrive className="w-5 h-5 text-slate-500" />
              <span>No rack appliances match the selected warranty tier.</span>
            </div>
          )}
        </div>

        {/* Upcoming Replacement Schedule Callout */}
        <div className="pt-3 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 text-slate-300">
            <Clock className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span>
              Next warranty renewal due:{' '}
              <strong className="font-mono text-orange-300">
                {warrantyWarningEntries[0]?.hostname ||
                  allLifecycleEntries.slice().sort((a, b) => a.daysUntilEol - b.daysUntilEol)[0]
                    ?.hostname ||
                  'None'}
              </strong>{' '}
              (
              {warrantyWarningEntries[0]
                ? warrantyWarningEntries[0].daysUntilWarrantyExpiry <= 0
                  ? `Expired ${Math.abs(warrantyWarningEntries[0].daysUntilWarrantyExpiry)}d`
                  : `${warrantyWarningEntries[0].daysUntilWarrantyExpiry}d · ${warrantyWarningEntries[0].warrantyExpiryDate}`
                : 'On schedule'}
              )
            </span>
          </div>
          <span className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-400">
            <ShieldCheck className="w-3.5 h-3.5" />
            {lifecycleSummary.active + lifecycleSummary.extended}/{allLifecycleEntries.length} Under
            Vendor SLA
          </span>
        </div>
      </section>
    </div>
  );
};
