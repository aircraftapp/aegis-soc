import React, { useState } from 'react';
import {
  Globe,
  Layers,
  AlertTriangle,
  CheckCircle2,
  Play,
  Square,
  Download,
  Server,
  ShieldCheck,
  Activity,
  Building2,
  Plus,
  Lock,
  X,
} from 'lucide-react';
import {
  FleetRegionAggregate,
  FleetRegionId,
  TenantAggregate,
  TenantDefinition,
} from '../utils/hyperscaleFirewallFleet';

export interface CanaryRolloutState {
  phase:
    | 'idle'
    | 'wave1_canary'
    | 'wave2_early'
    | 'wave3_regional'
    | 'wave4_global'
    | 'completed'
    | 'halted';
  progressPct: number;
  syncedNodesCount: number;
  targetNodesCount: number;
  activeWaveLabel: string;
  tenantScopeLabel: string;
}

interface HyperscaleFleetCommandBarProps {
  isHyperscaleMode: boolean;
  onToggleHyperscaleMode: (enabled: boolean) => void;
  coreCount: number;
  globalFleetCount: number;
  scopedFleetCount: number;
  enforcingCount: number;
  degradedCount: number;
  driftCount: number;
  aggregateBlockedToday: number;
  aggregateThroughputTbps: number;
  tenantAggregates: TenantAggregate[];
  selectedTenantId: string | 'ALL';
  onSelectTenant: (tenantId: string | 'ALL') => void;
  onProvisionTenant: (tenant: TenantDefinition, initialNodeCount: number) => void;
  regionAggregates: FleetRegionAggregate[];
  selectedRegion: FleetRegionId | 'ALL';
  onSelectRegion: (region: FleetRegionId | 'ALL') => void;
  healthFilter: 'all' | 'drift' | 'degraded' | 'enforcing';
  onSelectHealthFilter: (filter: 'all' | 'drift' | 'degraded' | 'enforcing') => void;
  rolloutState: CanaryRolloutState;
  onStartCanaryRollout: () => void;
  onHaltCanaryRollout: () => void;
  onExportFleetDriftCsv: () => void;
}

export const HyperscaleFleetCommandBar: React.FC<HyperscaleFleetCommandBarProps> = ({
  isHyperscaleMode,
  onToggleHyperscaleMode,
  coreCount,
  globalFleetCount,
  scopedFleetCount,
  enforcingCount,
  degradedCount,
  driftCount,
  aggregateBlockedToday,
  aggregateThroughputTbps,
  tenantAggregates,
  selectedTenantId,
  onSelectTenant,
  onProvisionTenant,
  regionAggregates,
  selectedRegion,
  onSelectRegion,
  healthFilter,
  onSelectHealthFilter,
  rolloutState,
  onStartCanaryRollout,
  onHaltCanaryRollout,
  onExportFleetDriftCsv,
}) => {
  const [showProvisionForm, setShowProvisionForm] = useState(false);
  const [newOrgName, setNewOrgName] = useState('');
  const [newShortCode, setNewShortCode] = useState('');
  const [newCompliance, setNewCompliance] = useState('NIS2 · ISO 27001 · IEC 62443');
  const [newShardCount, setNewShardCount] = useState(500);

  const activeTenantObj =
    selectedTenantId === 'ALL'
      ? null
      : tenantAggregates.find((t) => t.tenant.id === selectedTenantId)?.tenant ?? null;

  const isRollingOut =
    rolloutState.phase === 'wave1_canary' ||
    rolloutState.phase === 'wave2_early' ||
    rolloutState.phase === 'wave3_regional' ||
    rolloutState.phase === 'wave4_global';

  const handleSubmitNewTenant = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newOrgName.trim()) return;
    const cleanCode =
      (newShortCode.trim() || newOrgName.trim().slice(0, 7))
        .toUpperCase()
        .replace(/[^A-Z0-9-]/g, '') || 'TEN-NEW';
    const nextIdx = tenantAggregates.length + 1;
    const vrfNum = 1000 + nextIdx * 1010;
    const created: TenantDefinition = {
      id: `ten-custom-${Date.now().toString(36)}`,
      name: newOrgName.trim(),
      shortCode: cleanCode,
      vrfId: `VRF-${vrfNum}`,
      vni: vrfNum * 10,
      complianceRegime: newCompliance.trim() || 'NIS2 · Zero Trust',
      isolationMode: 'Dedicated VRF + VXLAN EVPN + SPIFFE Trust Domain',
      spiffeTrustDomain: `spiffe://${cleanCode.toLowerCase()}.aegiscore.eu`,
      weight: 10,
    };
    onProvisionTenant(created, Math.max(25, Math.min(2500, Number(newShardCount) || 250)));
    setNewOrgName('');
    setNewShortCode('');
    setShowProvisionForm(false);
  };

  return (
    <div className="bg-slate-900 border border-cyan-500/35 rounded-xl p-4 space-y-4">
      {/* Top Row: Fleet Scale Switcher + Canary Rollout Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pb-3 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <Server className="w-4 h-4 text-cyan-400 shrink-0" />
            <h2 className="text-sm font-bold text-slate-100">
              Multi-Tenant Hyperscale Firewall Control Plane
            </h2>
            <span
              className={`fw-policy-status-indicator inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[10px] font-mono font-bold uppercase whitespace-nowrap ${
                isHyperscaleMode
                  ? 'fw-policy-status-locked bg-cyan-950/80 text-cyan-200 border-cyan-500/60'
                  : 'bg-slate-950 text-slate-300 border-slate-700'
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  isHyperscaleMode ? 'bg-cyan-300 fw-policy-status-dot' : 'bg-slate-400'
                }`}
              />
              <span>
                {isHyperscaleMode
                  ? `${globalFleetCount.toLocaleString()} NODES · ${tenantAggregates.length} TENANTS`
                  : `CORE LAB (${coreCount} NODES)`}
              </span>
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Strict VRF/VNI multi-tenant isolation, 60 FPS windowed virtualization, 6-region sharding, and tenant-scoped 4-wave canary policy rollouts.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* Scale Switcher */}
          <div
            className="inline-flex items-center p-0.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono"
            role="group"
            aria-label="Firewall fleet scale"
          >
            <button
              type="button"
              onClick={() => onToggleHyperscaleMode(false)}
              className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                !isHyperscaleMode
                  ? 'bg-slate-800 text-slate-100 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Core ({coreCount})
            </button>
            <button
              type="button"
              onClick={() => onToggleHyperscaleMode(true)}
              className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                isHyperscaleMode
                  ? 'bg-cyan-950 text-cyan-200 font-bold border border-cyan-600/60'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Hyperscale (+15,000)
            </button>
          </div>

          <button
            type="button"
            onClick={() => setShowProvisionForm((prev) => !prev)}
            className="px-2.5 py-1.5 rounded-lg bg-purple-950/70 hover:bg-purple-900/70 border border-purple-600/60 text-purple-200 text-xs font-mono font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5 text-purple-300" />
            <span>Provision Tenant</span>
          </button>

          {isRollingOut ? (
            <button
              type="button"
              onClick={onHaltCanaryRollout}
              className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
            >
              <Square className="w-3.5 h-3.5 fill-current" />
              <span>Emergency Halt Rollout</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={onStartCanaryRollout}
              className="px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
              title="Run safe 4-wave canary policy push scoped strictly to the active tenant boundary"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              <span>
                {activeTenantObj
                  ? `Canary Rollout (${activeTenantObj.shortCode})`
                  : '4-Wave Canary Rollout'}
              </span>
            </button>
          )}

          <button
            type="button"
            onClick={onExportFleetDriftCsv}
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono font-semibold text-slate-200 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
            title="Export scoped tenant/fleet drift & health summary CSV"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export Drift CSV</span>
          </button>
        </div>
      </div>

      {/* Inline Provision New Isolated Tenant Form */}
      {showProvisionForm && (
        <form
          onSubmit={handleSubmitNewTenant}
          className="bg-slate-950 border border-purple-700/60 rounded-lg p-3.5 space-y-3 text-xs"
        >
          <div className="flex items-center justify-between">
            <span className="font-bold text-purple-200 flex items-center gap-1.5">
              <Building2 className="w-4 h-4 text-purple-400" />
              Provision New Isolated Tenant (Dedicated VRF / VXLAN VNI / SPIFFE Trust Domain)
            </span>
            <button
              type="button"
              onClick={() => setShowProvisionForm(false)}
              className="text-slate-400 hover:text-slate-100 cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
            <input
              type="text"
              required
              value={newOrgName}
              onChange={(e) => setNewOrgName(e.target.value)}
              placeholder="Tenant Org Name (e.g. Iberia Rail OT)"
              className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 placeholder-slate-400 focus:outline-none focus:border-purple-400"
            />
            <input
              type="text"
              value={newShortCode}
              onChange={(e) => setNewShortCode(e.target.value)}
              placeholder="Tenant Code (e.g. RAIL-OT)"
              className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-400 focus:outline-none focus:border-purple-400"
            />
            <input
              type="text"
              value={newCompliance}
              onChange={(e) => setNewCompliance(e.target.value)}
              placeholder="Compliance Regime (NIS2 / DORA)"
              className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-400 focus:outline-none focus:border-purple-400"
            />
            <div className="flex items-center gap-2">
              <input
                type="number"
                min={25}
                max={2500}
                step={25}
                value={newShardCount}
                onChange={(e) => setNewShardCount(Number(e.target.value))}
                aria-label="Initial firewall count for new tenant"
                className="w-24 bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 tabular-nums focus:outline-none focus:border-purple-400"
              />
              <button
                type="submit"
                className="flex-1 px-3 py-1.5 rounded-lg bg-purple-400 hover:bg-purple-300 text-slate-950 font-bold text-xs whitespace-nowrap cursor-pointer"
              >
                Deploy Shard
              </button>
            </div>
          </div>
        </form>
      )}

      {/* Multi-Tenant Selector & Isolation Boundary Strip */}
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
          <span className="inline-flex items-center gap-1 text-purple-300 font-bold uppercase mr-1">
            <Building2 className="w-3.5 h-3.5" />
            Tenants:
          </span>
          <button
            type="button"
            onClick={() => onSelectTenant('ALL')}
            className={`px-2.5 py-1 rounded-lg border transition-colors cursor-pointer tabular-nums ${
              selectedTenantId === 'ALL'
                ? 'bg-purple-950/85 text-purple-100 border-purple-500/80 font-bold'
                : 'bg-slate-950 text-slate-300 border-slate-800 hover:border-slate-700'
            }`}
          >
            All Tenants · MSSP Global ({globalFleetCount.toLocaleString()})
          </button>
          {tenantAggregates.map((agg) => {
            const isActive = selectedTenantId === agg.tenant.id;
            return (
              <button
                key={agg.tenant.id}
                type="button"
                onClick={() => onSelectTenant(isActive ? 'ALL' : agg.tenant.id)}
                title={`${agg.tenant.name} · ${agg.tenant.vrfId} (VNI ${agg.tenant.vni}) · ${agg.tenant.complianceRegime}`}
                className={`px-2.5 py-1 rounded-lg border transition-colors inline-flex items-center gap-1.5 cursor-pointer tabular-nums ${
                  isActive
                    ? 'bg-purple-950/85 text-purple-100 border-purple-500/80 font-bold'
                    : 'bg-slate-950 text-slate-300 border-slate-800 hover:border-purple-700/60'
                }`}
              >
                <span className="font-bold text-purple-200">{agg.tenant.shortCode}</span>
                <span className="text-slate-400">{agg.tenant.vrfId}</span>
                <span className="text-cyan-300 font-semibold">{agg.total.toLocaleString()}</span>
                {agg.drift > 0 && (
                  <span className="text-amber-300">· {agg.drift}</span>
                )}
              </button>
            );
          })}
        </div>

        {/* Active Tenant Isolation Context Banner */}
        {activeTenantObj && (
          <div className="rounded-lg bg-purple-950/30 border border-purple-700/50 px-3 py-2 flex flex-col md:flex-row md:items-center justify-between gap-2 text-[11px] font-mono">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <span className="inline-flex items-center gap-1 font-bold text-purple-200">
                <Lock className="w-3.5 h-3.5 text-purple-400" />
                Tenant Isolation Active: {activeTenantObj.name}
              </span>
              <span className="text-cyan-300">
                {activeTenantObj.vrfId} · VNI {activeTenantObj.vni}
              </span>
              <span className="text-emerald-300">{activeTenantObj.spiffeTrustDomain}</span>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-slate-300">
              <span>{activeTenantObj.isolationMode}</span>
              <span className="text-slate-500">·</span>
              <span className="text-amber-200 font-semibold">{activeTenantObj.complianceRegime}</span>
            </div>
          </div>
        )}
      </div>

      {/* Fleet-Wide KPI Aggregates (4 crisp metrics scoped to active tenant or global) */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
        <div className="bg-slate-950/75 border border-slate-800 rounded-lg p-3">
          <div className="text-[10px] uppercase tracking-wider text-slate-400 flex items-center justify-between">
            <span>{activeTenantObj ? `${activeTenantObj.shortCode} Firewalls` : 'Managed Firewalls'}</span>
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
          </div>
          <div className="text-xl font-bold text-slate-100 tabular-nums mt-0.5">
            {scopedFleetCount.toLocaleString()}
          </div>
          <div className="text-[11px] text-emerald-300 tabular-nums mt-0.5">
            {enforcingCount.toLocaleString()} enforcing · {degradedCount.toLocaleString()} degraded
          </div>
        </div>

        <div className="bg-slate-950/75 border border-slate-800 rounded-lg p-3">
          <div className="text-[10px] uppercase tracking-wider text-slate-400 flex items-center justify-between">
            <span>Policy Drift ({activeTenantObj ? activeTenantObj.vrfId : 'Global'})</span>
            <AlertTriangle className={`w-3.5 h-3.5 ${driftCount > 0 ? 'text-amber-400' : 'text-emerald-400'}`} />
          </div>
          <div
            className={`text-xl font-bold tabular-nums mt-0.5 ${
              driftCount > 0 ? 'text-amber-300' : 'text-emerald-300'
            }`}
          >
            {driftCount.toLocaleString()}
          </div>
          <div className="text-[11px] text-slate-400 tabular-nums mt-0.5">
            {scopedFleetCount > 0
              ? `${(((scopedFleetCount - driftCount) / scopedFleetCount) * 100).toFixed(2)}% in compliance`
              : '100% synced'}
          </div>
        </div>

        <div className="bg-slate-950/75 border border-slate-800 rounded-lg p-3">
          <div className="text-[10px] uppercase tracking-wider text-slate-400 flex items-center justify-between">
            <span>Blocked Packets (24h)</span>
            <Layers className="w-3.5 h-3.5 text-cyan-400" />
          </div>
          <div className="text-xl font-bold text-cyan-300 tabular-nums mt-0.5">
            {aggregateBlockedToday >= 1_000_000_000
              ? `${(aggregateBlockedToday / 1_000_000_000).toFixed(2)}B`
              : aggregateBlockedToday >= 1_000_000
                ? `${(aggregateBlockedToday / 1_000_000).toFixed(1)}M`
                : aggregateBlockedToday.toLocaleString()}
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">
            Tenant-isolated eBPF / PF / IPFW tables
          </div>
        </div>

        <div className="bg-slate-950/75 border border-slate-800 rounded-lg p-3">
          <div className="text-[10px] uppercase tracking-wider text-slate-400 flex items-center justify-between">
            <span>Aggregate Dataplane</span>
            <Activity className="w-3.5 h-3.5 text-sky-400" />
          </div>
          <div className="text-xl font-bold text-sky-300 tabular-nums mt-0.5">
            {aggregateThroughputTbps >= 1
              ? `${aggregateThroughputTbps.toFixed(1)} Tbps`
              : `${(aggregateThroughputTbps * 1000).toFixed(1)} Gbps`}
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">
            {activeTenantObj ? `Isolated ${activeTenantObj.vrfId} slice` : `${tenantAggregates.length} isolated VRFs · 6 regions`}
          </div>
        </div>
      </div>

      {/* Live 4-Wave Canary Rollout Progress Bar */}
      {rolloutState.phase !== 'idle' && (
        <div
          className={`rounded-lg border p-3 space-y-2 text-xs font-mono ${
            rolloutState.phase === 'halted'
              ? 'bg-rose-950/40 border-rose-700/70 text-rose-200'
              : rolloutState.phase === 'completed'
                ? 'bg-emerald-950/40 border-emerald-700/70 text-emerald-200'
                : 'bg-cyan-950/40 border-cyan-700/70 text-cyan-200'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-bold flex items-center gap-1.5">
              {rolloutState.phase === 'completed' ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              ) : rolloutState.phase === 'halted' ? (
                <AlertTriangle className="w-4 h-4 text-rose-400" />
              ) : (
                <Activity className="w-4 h-4 text-cyan-400 animate-pulse" />
              )}
              <span>
                [{rolloutState.tenantScopeLabel}] {rolloutState.activeWaveLabel}
              </span>
            </span>
            <span className="tabular-nums">
              {rolloutState.syncedNodesCount.toLocaleString()} /{' '}
              {rolloutState.targetNodesCount.toLocaleString()} nodes ({rolloutState.progressPct}%)
            </span>
          </div>
          <div className="w-full h-2 rounded-full bg-slate-950 overflow-hidden border border-slate-800">
            <div
              className={`h-full transition-all duration-300 ${
                rolloutState.phase === 'halted'
                  ? 'bg-rose-500'
                  : rolloutState.phase === 'completed'
                    ? 'bg-emerald-400'
                    : 'bg-cyan-400'
              }`}
              style={{ width: `${rolloutState.progressPct}%` }}
            />
          </div>
        </div>
      )}

      {/* Regional Sharding Filter Strip + Health Quick Triage */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2.5 pt-1">
        <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
          <Globe className="w-3.5 h-3.5 text-slate-400 mr-0.5 shrink-0" />
          <button
            type="button"
            onClick={() => onSelectRegion('ALL')}
            className={`px-2 py-1 rounded border transition-colors cursor-pointer ${
              selectedRegion === 'ALL'
                ? 'bg-cyan-950/80 text-cyan-200 border-cyan-500/70 font-bold'
                : 'bg-slate-950 text-slate-300 border-slate-800 hover:border-slate-700'
            }`}
          >
            All Regions ({scopedFleetCount.toLocaleString()})
          </button>
          {regionAggregates.map((reg) => (
            <button
              key={reg.region}
              type="button"
              onClick={() =>
                onSelectRegion(selectedRegion === reg.region ? 'ALL' : reg.region)
              }
              className={`px-2 py-1 rounded border transition-colors inline-flex items-center gap-1.5 cursor-pointer tabular-nums ${
                selectedRegion === reg.region
                  ? 'bg-cyan-950/80 text-cyan-200 border-cyan-500/70 font-bold'
                  : 'bg-slate-950 text-slate-300 border-slate-800 hover:border-slate-700'
              }`}
            >
              <span>{reg.label}</span>
              <span className="text-slate-400">{reg.total.toLocaleString()}</span>
              {reg.drift > 0 && (
                <span className="text-amber-300 font-semibold">· {reg.drift} drift</span>
              )}
            </button>
          ))}
        </div>

        {/* Triage Status Filter */}
        <div
          className="inline-flex items-center p-0.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono shrink-0"
          role="group"
          aria-label="Filter fleet by health or drift"
        >
          {(
            [
              { id: 'all', label: 'All' },
              { id: 'drift', label: `Drift (${driftCount.toLocaleString()})` },
              { id: 'degraded', label: `Degraded (${degradedCount.toLocaleString()})` },
              { id: 'enforcing', label: 'Enforcing' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectHealthFilter(item.id)}
              className={`px-2 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer tabular-nums ${
                healthFilter === item.id
                  ? item.id === 'drift' || item.id === 'degraded'
                    ? 'bg-amber-950/80 text-amber-200 font-bold'
                    : 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>
    </div>
  );
};
