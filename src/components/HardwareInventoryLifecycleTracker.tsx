import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cpu,
  Download,
  KeyRound,
  Network,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';
import { EdrSensor, FirewallAssetLifecycle, FirewallNode } from '../types/security';
import { INITIAL_FIREWALL_LIFECYCLES } from '../data/lifecycleAndSandboxData';
import { INITIAL_EDR_SENSORS, INITIAL_FIREWALL_NODES } from '../data/mockSecurityData';

export type HardwareCategory = 'Open-Source HSM (Nitrokey NetHSM / CrypTech)' | 'Server Racks' | 'Network Hardware';
export type HardwareStatus =
  | 'Operational'
  | 'Patch Required'
  | 'Critical CVE'
  | 'EOL Warning'
  | 'Degraded';

export interface UnifiedHardwareAsset {
  id: string;
  assetName: string;
  category: HardwareCategory;
  hardwareModel: string;
  rackLocation: string;
  status: HardwareStatus;
  firmwareVersion: string;
  targetFirmware: string;
  unpatchedCves: number;
  eolDate: string;
  eosDate: string;
  daysUntilEol: number;
  lifecycleStage: string;
  lastAudit: string;
  telemetryNote: string;
}

interface HardwareInventoryLifecycleTrackerProps {
  lifecycleAssets?: FirewallAssetLifecycle[];
  firewalls?: FirewallNode[];
  edrSensors?: EdrSensor[];
}

function mapComplianceToStatus(
  compliance: FirewallAssetLifecycle['patchCompliance']
): HardwareStatus {
  if (compliance === 'CRITICAL_CVE') return 'Critical CVE';
  if (compliance === 'EOL_WARNING') return 'EOL Warning';
  if (compliance === 'PATCH_REQUIRED') return 'Patch Required';
  return 'Operational';
}

function classifyLifecycleCategory(asset: FirewallAssetLifecycle): HardwareCategory {
  const combined = `${asset.platform} ${asset.hardwareModel} ${asset.nodeName}`.toLowerCase();
  if (combined.includes('thales') || combined.includes('luna') || combined.includes('hsm')) {
    return 'Open-Source HSM (Nitrokey NetHSM / CrypTech)';
  }
  if (
    combined.includes('poweredge') ||
    combined.includes('supermicro') ||
    combined.includes('proliant') ||
    combined.includes('server') ||
    combined.includes('xeon')
  ) {
    return 'Server Racks';
  }
  return 'Network Hardware';
}

function assignRackSlot(id: string, category: HardwareCategory, idx: number): string {
  if (category === 'Open-Source HSM (Nitrokey NetHSM / CrypTech)') {
    return id.includes('01')
      ? 'Paris Vault · Cage-A · Rack R01-U04 (Dual-PSU)'
      : 'Frankfurt Vault · Cage-B · Rack R02-U04 (HA Peer)';
  }
  if (category === 'Server Racks') {
    const rackNum = String((idx % 4) + 1).padStart(2, '0');
    const unitNum = String(10 + ((idx * 4) % 28)).padStart(2, '0');
    return `EU-Sovereign DC1 · Rack S${rackNum}-U${unitNum}`;
  }
  const netRack = String((idx % 3) + 1).padStart(2, '0');
  const netUnit = String(4 + ((idx * 3) % 24)).padStart(2, '0');
  return `Core Perimeter Cage · Rack N${netRack}-U${netUnit}`;
}

export const HardwareInventoryLifecycleTracker: React.FC<
  HardwareInventoryLifecycleTrackerProps
> = ({
  lifecycleAssets = INITIAL_FIREWALL_LIFECYCLES,
  firewalls = INITIAL_FIREWALL_NODES,
  edrSensors = INITIAL_EDR_SENSORS,
}) => {
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | HardwareCategory>('ALL');
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'AT_RISK' | 'OPERATIONAL'>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>('lc-thales-luna-hsm-01');

  const aggregatedAssets = useMemo<UnifiedHardwareAsset[]>(() => {
    const seenNames = new Set<string>();
    const items: UnifiedHardwareAsset[] = [];

    // 1. Ingest all tracked hardware lifecycle assets (Open-Source HSM (Nitrokey NetHSM / CrypTech), Rack Servers, Network Firewalls/OT)
    lifecycleAssets.forEach((asset, idx) => {
      const category = classifyLifecycleCategory(asset);
      seenNames.add(asset.nodeName.toLowerCase());
      items.push({
        id: asset.id,
        assetName: asset.nodeName,
        category,
        hardwareModel: asset.hardwareModel,
        rackLocation: assignRackSlot(asset.id, category, idx),
        status: mapComplianceToStatus(asset.patchCompliance),
        firmwareVersion: asset.currentFirmware,
        targetFirmware: asset.targetLtsFirmware,
        unpatchedCves: asset.unpatchedCvesCount,
        eolDate: asset.eolDate,
        eosDate: asset.eosDate,
        daysUntilEol: asset.daysUntilEol,
        lifecycleStage: asset.lifecycleStage,
        lastAudit: asset.lastPatchAudit,
        telemetryNote:
          category === 'Open-Source HSM (Nitrokey NetHSM / CrypTech)'
            ? asset.unpatchedCvesCount > 0
              ? 'FIPS 140-3 L3 PED Vault · NTLS cert pinning & PKCS#11 firmware patch staged (40%)'
              : 'FIPS 140-3 L3 HA Member · Thermal 41°C · Battery nominal · PQC Pack 10.7.2 active'
            : `${asset.platform} · Rollout stage: ${asset.updateCycleStatus} (${asset.deploymentProgressPct}%)`,
      });
    });

    // 2. Add any additional network firewall appliances from INITIAL_FIREWALL_NODES not already in lifecycleAssets
    firewalls.forEach((fw, idx) => {
      if (seenNames.has(fw.name.toLowerCase())) return;
      seenNames.add(fw.name.toLowerCase());
      const isDegraded = fw.status === 'degraded';
      items.push({
        id: `hw-fw-${fw.id}`,
        assetName: fw.name,
        category: 'Network Hardware',
        hardwareModel: `${fw.type.replace(/_/g, ' ').toUpperCase()} Appliance`,
        rackLocation: `${fw.location} · Rack N0${(idx % 3) + 1}-U${12 + idx * 2}`,
        status: isDegraded ? 'Degraded' : 'Operational',
        firmwareVersion: fw.osVersion,
        targetFirmware: `${fw.osVersion} (Current)`,
        unpatchedCves: isDegraded ? 1 : 0,
        eolDate: '2029-12-31',
        eosDate: '2030-12-31',
        daysUntilEol: 1120,
        lifecycleStage: 'Mainstream',
        lastAudit: '2026-12-07',
        telemetryNote: `Live uptime ${fw.uptime} · ${(fw.throughputMbps / 1000).toFixed(1)} Gbps throughput · ${fw.activeRulesCount} active rules`,
      });
    });

    // 3. Add bare-metal compute / server rack nodes backing EDR sensors
    edrSensors.forEach((sensor, idx) => {
      if (seenNames.has(sensor.hostname.toLowerCase())) return;
      seenNames.add(sensor.hostname.toLowerCase());
      const status: HardwareStatus =
        sensor.status === 'quarantined'
          ? 'Degraded'
          : sensor.status === 'warning' || sensor.anomalyScore >= 60
          ? 'Patch Required'
          : 'Operational';

      items.push({
        id: `hw-rack-${sensor.id}`,
        assetName: sensor.hostname,
        category: 'Server Racks',
        hardwareModel:
          sensor.os.includes('Windows')
            ? 'Dell PowerEdge R760 2U Compute Blade'
            : sensor.os.includes('OpenBSD') || sensor.os.includes('FreeBSD')
            ? 'Supermicro SYS-111C 1U Sovereign Node'
            : 'HPE ProLiant DL380 Gen11 Rack Server',
        rackLocation: `EU-Sovereign DC2 · Rack C0${(idx % 3) + 1}-U${16 + idx * 2} (${sensor.ip})`,
        status,
        firmwareVersion: `${sensor.os} · Agent ${sensor.agentVersion}`,
        targetFirmware: `${sensor.os} · Hardened Kernel LTS`,
        unpatchedCves: status === 'Operational' ? 0 : 1,
        eolDate: sensor.os.includes('2025') ? '2030-10-14' : '2029-06-30',
        eosDate: sensor.os.includes('2025') ? '2034-10-14' : '2030-06-30',
        daysUntilEol: sensor.os.includes('2025') ? 1407 : 936,
        lifecycleStage: 'Mainstream',
        lastAudit: '2026-12-07',
        telemetryNote: `Engine: ${sensor.kernelEngine} · CPU ${sensor.cpuUsage}% · MEM ${sensor.memoryUsage}% · Anomaly ${sensor.anomalyScore}/100`,
      });
    });

    // Put Open-Source HSM (Nitrokey NetHSM / CrypTech) first, then Critical/EOL risk, then by shortest EOL horizon
    const catRank: Record<HardwareCategory, number> = {
      'Open-Source HSM (Nitrokey NetHSM / CrypTech)': 0,
      'Network Hardware': 1,
      'Server Racks': 2,
    };
    return items.sort(
      (a, b) =>
        catRank[a.category] - catRank[b.category] || a.daysUntilEol - b.daysUntilEol
    );
  }, [lifecycleAssets, firewalls, edrSensors]);

  const filteredAssets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return aggregatedAssets.filter((item) => {
      if (categoryFilter !== 'ALL' && item.category !== categoryFilter) return false;
      if (statusFilter === 'OPERATIONAL' && item.status !== 'Operational') return false;
      if (statusFilter === 'AT_RISK' && item.status === 'Operational') return false;
      if (!q) return true;
      return (
        item.assetName.toLowerCase().includes(q) ||
        item.hardwareModel.toLowerCase().includes(q) ||
        item.firmwareVersion.toLowerCase().includes(q) ||
        item.rackLocation.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q)
      );
    });
  }, [aggregatedAssets, categoryFilter, statusFilter, searchQuery]);

  const metrics = useMemo(() => {
    const hsmCount = aggregatedAssets.filter((a) => a.category === 'Open-Source HSM (Nitrokey NetHSM / CrypTech)').length;
    const rackCount = aggregatedAssets.filter((a) => a.category === 'Server Racks').length;
    const networkCount = aggregatedAssets.filter((a) => a.category === 'Network Hardware').length;
    const atRiskCount = aggregatedAssets.filter((a) => a.status !== 'Operational').length;
    const eolUnder365 = aggregatedAssets.filter((a) => a.daysUntilEol <= 365).length;
    const totalCves = aggregatedAssets.reduce((sum, a) => sum + a.unpatchedCves, 0);
    return { hsmCount, rackCount, networkCount, atRiskCount, eolUnder365, totalCves };
  }, [aggregatedAssets]);

  const chartData = useMemo(() => {
    const categories: HardwareCategory[] = [
      'Open-Source HSM (Nitrokey NetHSM / CrypTech)',
      'Server Racks',
      'Network Hardware',
    ];
    return categories.map((cat) => {
      const subset = aggregatedAssets.filter((a) => a.category === cat);
      return {
        category: cat === 'Open-Source HSM (Nitrokey NetHSM / CrypTech)' ? 'Open-Source HSM (NetHSM / SoftHSMv2)' : cat,
        operational: subset.filter((a) => a.status === 'Operational').length,
        patchRequired: subset.filter((a) => a.status === 'Patch Required').length,
        criticalOrEol: subset.filter(
          (a) =>
            a.status === 'Critical CVE' ||
            a.status === 'EOL Warning' ||
            a.status === 'Degraded'
        ).length,
      };
    });
  }, [aggregatedAssets]);

  const handleExportInventory = () => {
    const payload = {
      exportedAtUtc: new Date().toISOString(),
      totalAssets: aggregatedAssets.length,
      summary: metrics,
      assets: aggregatedAssets,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-hardware-inventory-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="Hardware Inventory and Lifecycle Tracker"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-purple-300 font-semibold">Open-Source HSM (Nitrokey NetHSM / CrypTech)</span>
            <span aria-hidden="true">·</span>
            <span className="text-cyan-300 font-semibold">Server Racks</span>
            <span aria-hidden="true">·</span>
            <span className="text-emerald-300 font-semibold">Network &amp; OT Appliances</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              {aggregatedAssets.length} Tracked Physical Assets
            </span>
          </div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Server className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>Hardware Inventory &amp; Lifecycle Tracker</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Aggregated fleet ledger across FIPS 140-3 Level 3 Open-Source HSM (Nitrokey NetHSM / CrypTech) vaults, bare-metal server racks, and perimeter/OT network hardware tracking firmware compliance, unpatched CVEs, and End-of-Life (EOL) horizons.
          </p>
        </div>

        <button
          type="button"
          onClick={handleExportInventory}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-100 transition-colors cursor-pointer whitespace-nowrap self-start lg:self-auto"
        >
          <Download className="w-3.5 h-3.5 text-cyan-400" />
          <span>Export Hardware Ledger (JSON)</span>
        </button>
      </div>

      {/* KPI Strip + Category Health Chart */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        <div className="xl:col-span-7 grid grid-cols-2 sm:grid-cols-4 border border-slate-800 rounded-lg bg-slate-950/60 divide-y sm:divide-y-0 sm:divide-x divide-slate-800 font-mono">
          <div className="p-3.5 space-y-1">
            <div className="text-[11px] text-slate-400">Open-Source HSM (Nitrokey NetHSM / CrypTech)</div>
            <div className="text-xl font-bold text-purple-300 tabular-nums">
              {metrics.hsmCount} Units
            </div>
            <div className="text-[11px] text-slate-500">FIPS 140-3 L3 HA</div>
          </div>

          <div className="p-3.5 space-y-1">
            <div className="text-[11px] text-slate-400">Server Racks</div>
            <div className="text-xl font-bold text-cyan-300 tabular-nums">
              {metrics.rackCount} Nodes
            </div>
            <div className="text-[11px] text-slate-500">Compute &amp; EDR Hosts</div>
          </div>

          <div className="p-3.5 space-y-1">
            <div className="text-[11px] text-slate-400">Network Hardware</div>
            <div className="text-xl font-bold text-emerald-300 tabular-nums">
              {metrics.networkCount} Units
            </div>
            <div className="text-[11px] text-slate-500">NGFW · BSD · OT</div>
          </div>

          <div className="p-3.5 space-y-1">
            <div className="text-[11px] text-slate-400">EOL &lt;12m / CVEs</div>
            <div className="text-xl font-bold text-amber-300 tabular-nums">
              {metrics.eolUnder365} / {metrics.totalCves}
            </div>
            <div className="text-[11px] text-red-400/90 tabular-nums">
              {metrics.atRiskCount} assets need action
            </div>
          </div>
        </div>

        <div className="xl:col-span-5 bg-slate-950/60 border border-slate-800 rounded-lg p-3">
          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 mb-1.5">
            <span className="font-semibold text-slate-200">Hardware Posture by Class</span>
            <div className="flex items-center gap-3">
              <span className="text-emerald-400">Operational</span>
              <span className="text-amber-400">Patch</span>
              <span className="text-red-400">Critical/EOL</span>
            </div>
          </div>
          <div className="h-24 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={chartData}
                layout="vertical"
                margin={{ top: 2, right: 12, left: 10, bottom: 2 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                <XAxis
                  type="number"
                  allowDecimals={false}
                  tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  type="category"
                  dataKey="category"
                  width={106}
                  tick={{ fill: '#cbd5e1', fontSize: 10, fontFamily: 'monospace' }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                  }}
                />
                <Bar dataKey="operational" stackId="a" fill="#10b981" name="Operational" />
                <Bar dataKey="patchRequired" stackId="a" fill="#f59e0b" name="Patch Required" />
                <Bar dataKey="criticalOrEol" stackId="a" fill="#ef4444" name="Critical / EOL" radius={[0, 3, 3, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Filter & Search Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs">
            {(['ALL', 'Open-Source HSM (Nitrokey NetHSM / CrypTech)', 'Server Racks', 'Network Hardware'] as const).map(
              (cat) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setCategoryFilter(cat)}
                  className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    categoryFilter === cat
                      ? 'bg-slate-800 text-cyan-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {cat === 'ALL' ? 'All Hardware' : cat}
                </button>
              )
            )}
          </div>

          <div className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs">
            {(
              [
                { id: 'ALL', label: 'All Status' },
                { id: 'AT_RISK', label: 'Action Needed' },
                { id: 'OPERATIONAL', label: 'Operational' },
              ] as const
            ).map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => setStatusFilter(s.id)}
                className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  statusFilter === s.id
                    ? 'bg-slate-800 text-amber-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>

        <div className="relative">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter asset, rack, model, firmware..."
            className="pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-64"
          />
        </div>
      </div>

      {/* Hardware Inventory Table */}
      <div className="overflow-x-auto border border-slate-800 rounded-lg">
        {filteredAssets.length === 0 ? (
          <div className="p-8 text-center text-xs font-mono text-slate-400">
            No hardware assets match the selected filters.
          </div>
        ) : (
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/80 text-[11px] text-slate-400">
                <th className="py-2.5 px-4 font-semibold">Asset &amp; Hardware Model</th>
                <th className="py-2.5 px-3 font-semibold">Class</th>
                <th className="py-2.5 px-3 font-semibold">Hardware Status</th>
                <th className="py-2.5 px-3 font-semibold">Firmware Version</th>
                <th className="py-2.5 px-3 font-semibold text-right">CVEs</th>
                <th className="py-2.5 px-3 font-semibold text-right">EOL Date</th>
                <th className="py-2.5 px-4 font-semibold text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredAssets.map((item) => {
                const isExpanded = expandedId === item.id;
                const CategoryIcon =
                  item.category === 'Open-Source HSM (Nitrokey NetHSM / CrypTech)'
                    ? KeyRound
                    : item.category === 'Server Racks'
                    ? Cpu
                    : Network;

                const statusClass =
                  item.status === 'Operational'
                    ? 'text-emerald-400'
                    : item.status === 'Patch Required'
                    ? 'text-amber-300'
                    : 'text-red-400';

                const eolUrgent = item.daysUntilEol <= 180;
                const eolWarn = item.daysUntilEol > 180 && item.daysUntilEol <= 365;

                return (
                  <React.Fragment key={item.id}>
                    <tr
                      onClick={() => setExpandedId(isExpanded ? null : item.id)}
                      className="hover:bg-slate-800/40 transition-colors cursor-pointer"
                    >
                      <td className="py-2.5 px-4">
                        <div className="flex items-center gap-2">
                          <CategoryIcon
                            className={`w-3.5 h-3.5 shrink-0 ${
                              item.category === 'Open-Source HSM (Nitrokey NetHSM / CrypTech)'
                                ? 'text-purple-400'
                                : item.category === 'Server Racks'
                                ? 'text-cyan-400'
                                : 'text-emerald-400'
                            }`}
                          />
                          <span className="font-semibold text-slate-100">{item.assetName}</span>
                        </div>
                        <div className="text-[11px] font-sans text-slate-400 pl-5 mt-0.5">
                          {item.hardwareModel}
                        </div>
                      </td>

                      <td className="py-2.5 px-3 whitespace-nowrap text-slate-300">
                        {item.category}
                      </td>

                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className={`inline-flex items-center gap-1 font-bold ${statusClass}`}>
                          {item.status === 'Operational' ? (
                            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          ) : item.status === 'Patch Required' ? (
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                          ) : (
                            <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                          )}
                          <span>{item.status}</span>
                        </span>
                      </td>

                      <td className="py-2.5 px-3 max-w-[260px]">
                        <div className="text-slate-200 truncate" title={item.firmwareVersion}>
                          {item.firmwareVersion}
                        </div>
                        {item.targetFirmware !== item.firmwareVersion &&
                          !item.targetFirmware.includes('(Current)') && (
                            <div
                              className="text-[10px] text-cyan-400 truncate mt-0.5"
                              title={item.targetFirmware}
                            >
                              Target: {item.targetFirmware}
                            </div>
                          )}
                      </td>

                      <td className="py-2.5 px-3 text-right tabular-nums font-bold">
                        <span
                          className={
                            item.unpatchedCves > 0 ? 'text-red-400' : 'text-emerald-400'
                          }
                        >
                          {item.unpatchedCves}
                        </span>
                      </td>

                      <td className="py-2.5 px-3 text-right whitespace-nowrap tabular-nums">
                        <div
                          className={
                            eolUrgent
                              ? 'text-red-400 font-bold'
                              : eolWarn
                              ? 'text-amber-300 font-semibold'
                              : 'text-slate-200'
                          }
                        >
                          {item.eolDate}
                        </div>
                        <div className="text-[10px] text-slate-400">
                          {item.daysUntilEol}d remaining
                        </div>
                      </td>

                      <td className="py-2.5 px-4 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setExpandedId(isExpanded ? null : item.id);
                          }}
                          aria-label={`Toggle details for ${item.assetName}`}
                          className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer"
                        >
                          {isExpanded ? (
                            <ChevronUp className="w-3.5 h-3.5" />
                          ) : (
                            <ChevronDown className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </td>
                    </tr>

                    {isExpanded && (
                      <tr className="bg-slate-950/75">
                        <td colSpan={7} className="px-5 py-3 text-xs">
                          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                            <div>
                              <span className="text-[10px] text-slate-500 block">
                                Rack / Physical Placement
                              </span>
                              <span className="text-slate-200">{item.rackLocation}</span>
                            </div>
                            <div>
                              <span className="text-[10px] text-slate-500 block">
                                Lifecycle Stage &amp; End-of-Support (EOS)
                              </span>
                              <span className="text-slate-200 tabular-nums">
                                {item.lifecycleStage} · EOS {item.eosDate} · Audited {item.lastAudit}
                              </span>
                            </div>
                            <div>
                              <span className="text-[10px] text-slate-500 block">
                                Hardware Telemetry &amp; Advisory
                              </span>
                              <span className="text-cyan-300 font-sans">
                                {item.telemetryNote}
                              </span>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
};
