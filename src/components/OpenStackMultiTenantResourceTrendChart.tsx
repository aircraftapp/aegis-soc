import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  HardDrive,
  MemoryStick,
  TrendingUp,
  Wrench,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  Legend,
} from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';

export interface TenantResourceSeed {
  tenantId: string;
  tenantName: string;
  workloadProfile: string;
  novaVcpuPct: number;
  neutronQuotaPct: number;
  cinderCephPct: number;
}

interface TenantTrendPoint {
  timeZ: string;
  cpuPct: number;
  ramPct: number;
  ephemeralDiskPct: number;
}

type TrendViewMode = 'single_tenant' | 'compare_tenants';
type CompareDimension = 'ramPct' | 'cpuPct' | 'ephemeralDiskPct';
type TrendWindow = '1h' | '6h' | '24h';

const WINDOW_CONFIG: Record<TrendWindow, { label: string; stepMinutes: number; horizonLabel: string }> = {
  '1h': { label: '1H', stepMinutes: 5, horizonLabel: '60m Rolling Window (UTC)' },
  '6h': { label: '6H', stepMinutes: 30, horizonLabel: '6h Historical Window (UTC)' },
  '24h': { label: '24H', stepMinutes: 120, horizonLabel: '24h Historical Window (UTC)' },
};

interface OpenStackMultiTenantResourceTrendChartProps {
  clusterId: string;
  topologies: TenantResourceSeed[];
  isPolling: boolean;
}

const TENANT_LINE_COLORS = ['#22d3ee', '#a78bfa', '#f59e0b', '#10b981', '#f43f5e'];

function buildTenantHistory(
  tenant: TenantResourceSeed,
  idx: number,
  quotaExpanded: boolean,
  windowRange: TrendWindow
): TenantTrendPoint[] {
  const now = Date.now();
  const scale = quotaExpanded ? 0.78 : 1.0;
  const endCpu = Math.min(96, Math.round(tenant.novaVcpuPct * scale));
  const endRam = Math.min(
    97,
    Math.round((tenant.novaVcpuPct + (idx === 0 ? 11 : 6)) * scale)
  );
  const endDisk = Math.min(
    95,
    Math.round((tenant.cinderCephPct + (idx === 1 ? 10 : 4)) * scale)
  );

  // Broader lookback windows show steeper long-horizon consumption growth
  const windowMultiplier = windowRange === '24h' ? 1.45 : windowRange === '6h' ? 1.2 : 1.0;
  const rampCpu = (idx % 2 === 0 ? 16 : 9) * windowMultiplier;
  const rampRam = (idx === 0 ? 22 : 12) * windowMultiplier;
  const rampDisk = (idx === 1 ? 19 : 10) * windowMultiplier;
  const stepMs = WINDOW_CONFIG[windowRange].stepMinutes * 60 * 1000;

  return Array.from({ length: 12 }, (_, step) => {
    const ratio = step / 11;
    const t = formatZuluTime(new Date(now - (11 - step) * stepMs));
    const wave = Math.sin(step * 0.9 + idx) * 1.8;
    return {
      timeZ: t,
      cpuPct: Number(Math.max(12, Math.min(98, endCpu - rampCpu * (1 - ratio) + wave)).toFixed(1)),
      ramPct: Number(
        Math.max(15, Math.min(98, endRam - rampRam * (1 - ratio) + wave * 0.8)).toFixed(1)
      ),
      ephemeralDiskPct: Number(
        Math.max(10, Math.min(98, endDisk - rampDisk * (1 - ratio) + wave * 0.5)).toFixed(1)
      ),
    };
  });
}

export const OpenStackMultiTenantResourceTrendChart: React.FC<
  OpenStackMultiTenantResourceTrendChartProps
> = ({ clusterId, topologies, isPolling }) => {
  const [viewMode, setViewMode] = useState<TrendViewMode>('single_tenant');
  const [compareDim, setCompareDim] = useState<CompareDimension>('ramPct');
  const [trendWindow, setTrendWindow] = useState<TrendWindow>('6h');
  const [selectedTenantId, setSelectedTenantId] = useState<string>(
    topologies[0]?.tenantId ?? ''
  );
  const [expandedQuotaIds, setExpandedQuotaIds] = useState<string[]>([]);
  const [scaleNote, setScaleNote] = useState<string | null>(null);

  const [historyByTenant, setHistoryByTenant] = useState<Record<string, TenantTrendPoint[]>>({});

  // Sync selected tenant and rebuild baseline history when cluster, window, or tenants change
  useEffect(() => {
    if (topologies.length === 0) return;
    setSelectedTenantId((prev) =>
      topologies.some((t) => t.tenantId === prev) ? prev : topologies[0].tenantId
    );
    const nextMap: Record<string, TenantTrendPoint[]> = {};
    topologies.forEach((tenant, idx) => {
      nextMap[tenant.tenantId] = buildTenantHistory(
        tenant,
        idx,
        expandedQuotaIds.includes(tenant.tenantId),
        trendWindow
      );
    });
    setHistoryByTenant(nextMap);
  }, [clusterId, topologies, expandedQuotaIds, trendWindow]);

  // Live streaming incremental tick
  useEffect(() => {
    if (!isPolling || topologies.length === 0) return;
    const timer = window.setInterval(() => {
      const nowZ = formatZuluTime();
      setHistoryByTenant((prev) => {
        const next: Record<string, TenantTrendPoint[]> = {};
        topologies.forEach((tenant, idx) => {
          const series = prev[tenant.tenantId] ?? buildTenantHistory(tenant, idx, false, trendWindow);
          const last = series[series.length - 1] ?? {
            timeZ: nowZ,
            cpuPct: tenant.novaVcpuPct,
            ramPct: tenant.novaVcpuPct + 6,
            ephemeralDiskPct: tenant.cinderCephPct,
          };
          const drift = expandedQuotaIds.includes(tenant.tenantId) ? -0.15 : 0.35;
          const nextPoint: TenantTrendPoint = {
            timeZ: nowZ,
            cpuPct: Number(
              Math.max(15, Math.min(98, last.cpuPct + drift + (Math.random() - 0.45) * 1.4)).toFixed(1)
            ),
            ramPct: Number(
              Math.max(18, Math.min(98, last.ramPct + drift * 1.2 + (Math.random() - 0.45) * 1.2)).toFixed(1)
            ),
            ephemeralDiskPct: Number(
              Math.max(
                12,
                Math.min(98, last.ephemeralDiskPct + drift * 0.9 + (Math.random() - 0.48) * 0.9)
              ).toFixed(1)
            ),
          };
          next[tenant.tenantId] = [...series.slice(-14), nextPoint];
        });
        return next;
      });
    }, 4500);
    return () => window.clearInterval(timer);
  }, [isPolling, topologies, expandedQuotaIds, trendWindow]);

  const activeTenant = useMemo(
    () => topologies.find((t) => t.tenantId === selectedTenantId) ?? topologies[0],
    [topologies, selectedTenantId]
  );

  const activeSeries = useMemo(
    () => (activeTenant ? historyByTenant[activeTenant.tenantId] ?? [] : []),
    [activeTenant, historyByTenant]
  );

  const latestMetrics = activeSeries[activeSeries.length - 1] ?? {
    timeZ: formatZuluTime(),
    cpuPct: activeTenant?.novaVcpuPct ?? 0,
    ramPct: (activeTenant?.novaVcpuPct ?? 0) + 5,
    ephemeralDiskPct: activeTenant?.cinderCephPct ?? 0,
  };

  // Detect highest exhaustion risk across active tenant's CPU / RAM / Ephemeral Disk
  const exhaustionRisk = useMemo(() => {
    const first = activeSeries[0];
    const last = activeSeries[activeSeries.length - 1];
    if (!first || !last) return null;

    const candidates = [
      { label: 'RAM', current: last.ramPct, delta: last.ramPct - first.ramPct },
      { label: 'CPU', current: last.cpuPct, delta: last.cpuPct - first.cpuPct },
      {
        label: 'Ephemeral Disk',
        current: last.ephemeralDiskPct,
        delta: last.ephemeralDiskPct - first.ephemeralDiskPct,
      },
    ].sort((a, b) => b.current - a.current);

    const top = candidates[0];
    const isAtRisk = top.current >= 82 || (top.current >= 74 && top.delta >= 10);
    const hoursTo95 =
      top.delta > 1 ? Math.max(0.5, Number(((95 - top.current) / Math.max(1, top.delta)).toFixed(1))) : null;

    return {
      ...top,
      isAtRisk,
      hoursTo95,
    };
  }, [activeSeries]);

  // Cross-tenant comparison series for Recharts LineChart
  const comparisonSeries = useMemo(() => {
    if (topologies.length === 0) return [];
    const baseSeries = historyByTenant[topologies[0].tenantId] ?? [];
    return baseSeries.map((pt, idx) => {
      const row: Record<string, string | number> = { timeZ: pt.timeZ };
      topologies.forEach((tenant) => {
        const tSeries = historyByTenant[tenant.tenantId];
        row[tenant.tenantId] = tSeries?.[idx]?.[compareDim] ?? 0;
      });
      return row;
    });
  }, [topologies, historyByTenant, compareDim]);

  const handleExpandQuota = (tenant: TenantResourceSeed) => {
    setExpandedQuotaIds((prev) =>
      prev.includes(tenant.tenantId) ? prev : [...prev, tenant.tenantId]
    );
    setScaleNote(
      `[${formatZuluTime()}] Expanded Nova RAM/vCPU & Ephemeral NVMe quota (+25%) for ${tenant.tenantName} — exhaustion trajectory neutralized.`
    );
  };

  if (topologies.length === 0) return null;

  return (
    <div className="space-y-4 pt-4 border-t border-slate-800">
      {/* Section Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                exhaustionRisk?.isAtRisk
                  ? 'text-amber-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {exhaustionRisk?.isAtRisk
                ? `Exhaustion Watch · ${exhaustionRisk.label} ${exhaustionRisk.current.toFixed(1)}%`
                : 'Tenant Quotas Nominal (<85%)'}
            </span>
            <span aria-hidden="true">·</span>
            <span>RAM · vCPU · Ephemeral Disk</span>
            <span aria-hidden="true">·</span>
            <span>{WINDOW_CONFIG[trendWindow].horizonLabel}</span>
          </div>

          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <TrendingUp className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Multi-Tenant Resource Utilization Trend (RAM · CPU · Ephemeral Disk)</span>
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* Historical Lookback Selector */}
          <div
            role="group"
            aria-label="Select historical lookback window"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
          >
            {(['1h', '6h', '24h'] as const).map((win) => (
              <button
                key={win}
                type="button"
                onClick={() => setTrendWindow(win)}
                className={`px-2 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  trendWindow === win
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {WINDOW_CONFIG[win].label}
              </button>
            ))}
          </div>

          {/* View Mode Switcher */}
          <div
            role="group"
            aria-label="Multi-tenant trend view mode"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
          >
            <button
              type="button"
              onClick={() => setViewMode('single_tenant')}
              className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                viewMode === 'single_tenant'
                  ? 'bg-slate-800 text-cyan-200 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Per-Tenant Breakdown
            </button>
            <button
              type="button"
              onClick={() => setViewMode('compare_tenants')}
              className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                viewMode === 'compare_tenants'
                  ? 'bg-slate-800 text-cyan-200 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Compare All Tenants
            </button>
          </div>
        </div>
      </div>

      {/* Tenant Selector OR Compare Resource Selector */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        {viewMode === 'single_tenant' ? (
          <div
            role="group"
            aria-label="Select OpenStack tenant"
            className="flex flex-wrap items-center gap-1.5"
          >
            {topologies.map((tenant) => {
              const selected = activeTenant?.tenantId === tenant.tenantId;
              return (
                <button
                  key={tenant.tenantId}
                  type="button"
                  onClick={() => {
                    setSelectedTenantId(tenant.tenantId);
                    setScaleNote(null);
                  }}
                  className={`px-2.5 py-1 rounded-md border text-xs font-mono transition-colors cursor-pointer whitespace-nowrap ${
                    selected
                      ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                      : 'bg-slate-950 hover:bg-slate-800 border-slate-800 text-slate-300'
                  }`}
                >
                  {tenant.tenantName}
                </button>
              );
            })}
          </div>
        ) : (
          <div
            role="group"
            aria-label="Select resource metric to compare across tenants"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
          >
            {(
              [
                { id: 'ramPct', label: 'RAM Consumption (%)' },
                { id: 'cpuPct', label: 'vCPU Consumption (%)' },
                { id: 'ephemeralDiskPct', label: 'Ephemeral Disk (%)' },
              ] as const
            ).map((dim) => (
              <button
                key={dim.id}
                type="button"
                onClick={() => setCompareDim(dim.id)}
                className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  compareDim === dim.id
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {dim.label}
              </button>
            ))}
          </div>
        )}

        {activeTenant && exhaustActionNeeded(exhaustionRisk) && (
          <button
            type="button"
            onClick={() => handleExpandQuota(activeTenant)}
            className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
          >
            <Wrench className="w-3.5 h-3.5" />
            <span>Expand Quota +25% ({activeTenant.tenantName})</span>
          </button>
        )}
      </div>

      {scaleNote && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{scaleNote}</span>
        </div>
      )}

      {/* Chart + Selected Tenant Exhaustion Summary */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-slate-100">
              {viewMode === 'single_tenant'
                ? `${activeTenant?.tenantName} — Historical Consumption (%)`
                : `Cross-Tenant ${
                    compareDim === 'ramPct'
                      ? 'RAM'
                      : compareDim === 'cpuPct'
                      ? 'vCPU'
                      : 'Ephemeral Disk'
                  } Trajectory (%)`}
            </span>
            <span className="text-[11px] font-mono text-slate-400">
              Exhaustion Warning Threshold: 85%
            </span>
          </div>

          <div className="h-[225px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              {viewMode === 'single_tenant' ? (
                <AreaChart data={activeSeries} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="timeZ" stroke="#64748b" tick={{ fontSize: 10 }} />
                  <YAxis stroke="#64748b" tick={{ fontSize: 10 }} domain={[0, 100]} unit="%" />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      fontSize: '11px',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  <ReferenceLine
                    y={85}
                    stroke="#f59e0b"
                    strokeDasharray="4 4"
                    label={{
                      value: 'Exhaustion 85%',
                      position: 'insideTopRight',
                      fill: '#fbbf24',
                      fontSize: 10,
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="ramPct"
                    name="RAM %"
                    stroke="#a78bfa"
                    fill="#a78bfa"
                    fillOpacity={0.18}
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="cpuPct"
                    name="CPU (vCPU %)"
                    stroke="#22d3ee"
                    fill="#22d3ee"
                    fillOpacity={0.16}
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="ephemeralDiskPct"
                    name="Ephemeral Disk %"
                    stroke="#10b981"
                    fill="#10b981"
                    fillOpacity={0.14}
                    strokeWidth={2}
                  />
                </AreaChart>
              ) : (
                <LineChart
                  data={comparisonSeries}
                  margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="timeZ" stroke="#64748b" tick={{ fontSize: 10 }} />
                  <YAxis stroke="#64748b" tick={{ fontSize: 10 }} domain={[0, 100]} unit="%" />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      fontSize: '11px',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  <ReferenceLine
                    y={85}
                    stroke="#f59e0b"
                    strokeDasharray="4 4"
                    label={{
                      value: 'Exhaustion 85%',
                      position: 'insideTopRight',
                      fill: '#fbbf24',
                      fontSize: 10,
                    }}
                  />
                  {topologies.map((tenant, idx) => (
                    <Line
                      key={tenant.tenantId}
                      type="monotone"
                      dataKey={tenant.tenantId}
                      name={tenant.tenantName}
                      stroke={TENANT_LINE_COLORS[idx % TENANT_LINE_COLORS.length]}
                      strokeWidth={2}
                      dot={false}
                    />
                  ))}
                </LineChart>
              )}
            </ResponsiveContainer>
          </div>
        </div>

        {/* Right 4 Cols: Active Tenant Resource & Exhaustion Readout */}
        <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col justify-between gap-3">
          <div className="space-y-3">
            <div className="pb-2 border-b border-slate-800">
              <div className="text-xs font-bold text-slate-100">{activeTenant?.tenantName}</div>
              <div className="text-[11px] text-slate-400">{activeTenant?.workloadProfile}</div>
            </div>

            <div className="space-y-2.5 font-mono text-xs">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 text-slate-300">
                  <MemoryStick className="w-3.5 h-3.5 text-violet-400" />
                  <span>RAM Consumption</span>
                </span>
                <span
                  className={`font-bold tabular-nums ${
                    latestMetrics.ramPct >= 85 ? 'text-amber-300' : 'text-violet-300'
                  }`}
                >
                  {latestMetrics.ramPct.toFixed(1)}%
                </span>
              </div>

              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 text-slate-300">
                  <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                  <span>vCPU Consumption</span>
                </span>
                <span
                  className={`font-bold tabular-nums ${
                    latestMetrics.cpuPct >= 85 ? 'text-amber-300' : 'text-cyan-300'
                  }`}
                >
                  {latestMetrics.cpuPct.toFixed(1)}%
                </span>
              </div>

              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 text-slate-300">
                  <HardDrive className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Ephemeral Disk</span>
                </span>
                <span
                  className={`font-bold tabular-nums ${
                    latestMetrics.ephemeralDiskPct >= 85 ? 'text-amber-300' : 'text-emerald-300'
                  }`}
                >
                  {latestMetrics.ephemeralDiskPct.toFixed(1)}%
                </span>
              </div>
            </div>
          </div>

          <div
            className={`p-3 rounded-md border text-xs space-y-1 ${
              exhaustionRisk?.isAtRisk
                ? 'bg-amber-950/25 border-amber-700/60 text-amber-100'
                : 'bg-slate-900/70 border-slate-800 text-slate-300'
            }`}
          >
            <div className="font-semibold flex items-center gap-1.5">
              {exhaustionRisk?.isAtRisk ? (
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
              ) : (
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              )}
              <span>
                {exhaustionRisk?.isAtRisk
                  ? `${exhaustionRisk.label} Exhaustion Trend Detected`
                  : 'Headroom Verified Across All 3 Resources'}
              </span>
            </div>
            <p className="text-[11px] opacity-85 leading-relaxed">
              {exhaustionRisk?.isAtRisk
                ? `${exhaustionRisk.label} climbed +${exhaustionRisk.delta.toFixed(1)}% over ${WINDOW_CONFIG[trendWindow].label}.${
                    exhaustionRisk.hoursTo95
                      ? ` Projected 95% saturation in ~${exhaustionRisk.hoursTo95}h without quota expansion.`
                      : ''
                  }`
                : 'No tenant resource trajectory is approaching the 85% exhaustion guardband.'}
            </p>
          </div>

          {/* All-Tenant Peak Watchlist */}
          <div className="pt-2.5 border-t border-slate-800 space-y-1.5">
            <div className="text-[11px] font-mono text-slate-400">
              Cluster Tenant Peak Watchlist
            </div>
            <div className="divide-y divide-slate-800/70 font-mono text-[11px]">
              {topologies.map((tenant) => {
                const series = historyByTenant[tenant.tenantId];
                const last = series?.[series.length - 1];
                const peak = last
                  ? Math.max(last.ramPct, last.cpuPct, last.ephemeralDiskPct)
                  : tenant.novaVcpuPct;
                const isSelected = activeTenant?.tenantId === tenant.tenantId;
                return (
                  <button
                    key={tenant.tenantId}
                    type="button"
                    onClick={() => {
                      setSelectedTenantId(tenant.tenantId);
                      setViewMode('single_tenant');
                      setScaleNote(null);
                    }}
                    className={`w-full py-1.5 flex items-center justify-between gap-2 text-left transition-colors cursor-pointer ${
                      isSelected ? 'text-cyan-200 font-semibold' : 'text-slate-300 hover:text-slate-100'
                    }`}
                  >
                    <span className="truncate">{tenant.tenantName}</span>
                    <span
                      className={`tabular-nums shrink-0 ${
                        peak >= 85
                          ? 'text-amber-300 font-semibold'
                          : peak >= 75
                          ? 'text-cyan-300'
                          : 'text-emerald-300'
                      }`}
                    >
                      {peak.toFixed(1)}% · {peak >= 85 ? 'Watch' : 'Nominal'}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

function exhaustActionNeeded(
  risk: { isAtRisk: boolean } | null
): boolean {
  return Boolean(risk?.isAtRisk);
}
