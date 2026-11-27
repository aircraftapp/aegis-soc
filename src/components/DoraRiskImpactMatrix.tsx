import React, { useMemo, useState } from 'react';
import {
  ShieldAlert,
  Download,
  CheckCircle2,
  AlertTriangle,
  Euro,
  Clock,
  SlidersHorizontal,
  Server,
  Cpu,
} from 'lucide-react';
import { FirewallNode, EdrSensor } from '../types/security';

interface DoraRiskImpactMatrixProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
}

type AssetFilter = 'all' | 'firewall' | 'edr' | 'reportable';

interface DoraAssetRiskPoint {
  id: string;
  name: string;
  ip: string;
  assetClass: 'Firewall Gateway' | 'EDR Endpoint';
  platform: string;
  businessRole: string;
  severityLevel: 1 | 2 | 3 | 4 | 5;
  severityLabel: 'Low' | 'Moderate' | 'Elevated' | 'High' | 'Critical';
  impactBand: 1 | 2 | 3 | 4 | 5;
  impactBandLabel: string;
  estimatedFinancialImpactEur: number;
  hourlyDowntimeCostEur: number;
  regulatoryPenaltyBufferEur: number;
  recoveryCostEur: number;
  isDoraMajorReportable: boolean; // DORA Art. 18 & RTS EU 2024/1772 >= €100k or Critical Systemic
  reportingSla: string;
  liveTriggers: string[];
  mitigationPlan: string;
}

const SEVERITY_ROWS: { level: 5 | 4 | 3 | 2 | 1; label: 'Critical' | 'High' | 'Elevated' | 'Moderate' | 'Low' }[] = [
  { level: 5, label: 'Critical' },
  { level: 4, label: 'High' },
  { level: 3, label: 'Elevated' },
  { level: 2, label: 'Moderate' },
  { level: 1, label: 'Low' },
];

const IMPACT_COLS: { band: 1 | 2 | 3 | 4 | 5; shortLabel: string; range: string; majorThreshold: boolean }[] = [
  { band: 1, shortLabel: 'B1', range: '< €25k', majorThreshold: false },
  { band: 2, shortLabel: 'B2', range: '€25k–€100k', majorThreshold: false },
  { band: 3, shortLabel: 'B3', range: '€100k–€500k', majorThreshold: true },
  { band: 4, shortLabel: 'B4', range: '€500k–€2M', majorThreshold: true },
  { band: 5, shortLabel: 'B5', range: '> €2M', majorThreshold: true },
];

function severityToLabel(level: 1 | 2 | 3 | 4 | 5): DoraAssetRiskPoint['severityLabel'] {
  switch (level) {
    case 5:
      return 'Critical';
    case 4:
      return 'High';
    case 3:
      return 'Elevated';
    case 2:
      return 'Moderate';
    default:
      return 'Low';
  }
}

function eurToImpactBand(amountEur: number): { band: 1 | 2 | 3 | 4 | 5; label: string } {
  if (amountEur >= 2_000_000) return { band: 5, label: '> €2M (Systemic Critical)' };
  if (amountEur >= 500_000) return { band: 4, label: '€500k–€2M (Major Clearing)' };
  if (amountEur >= 100_000) return { band: 3, label: '€100k–€500k (DORA Art. 18 Major)' };
  if (amountEur >= 25_000) return { band: 2, label: '€25k–€100k (Internal Escalation)' };
  return { band: 1, label: '< €25k (Contained Operational)' };
}

function formatEurCompact(val: number): string {
  if (val >= 1_000_000) return `€${(val / 1_000_000).toFixed(2)}M`;
  if (val >= 1_000) return `€${Math.round(val / 1_000).toLocaleString()}k`;
  return `€${val.toLocaleString()}`;
}

function getMatrixCellTone(severity: number, impactBand: number): string {
  const product = severity * impactBand;
  if (product >= 16 || (severity >= 4 && impactBand >= 4)) {
    return 'bg-red-950/45 border-red-900/70 hover:border-red-500/80';
  }
  if (product >= 9 || (severity >= 3 && impactBand >= 3)) {
    return 'bg-amber-950/35 border-amber-900/60 hover:border-amber-500/80';
  }
  if (product >= 4) {
    return 'bg-slate-950/90 border-slate-800 hover:border-cyan-600/70';
  }
  return 'bg-emerald-950/20 border-slate-800/90 hover:border-emerald-600/70';
}

export const DoraRiskImpactMatrix: React.FC<DoraRiskImpactMatrixProps> = ({
  firewalls,
  edrSensors,
}) => {
  const [assetFilter, setAssetFilter] = useState<AssetFilter>('all');
  const [mitigatedAssetIds, setMitigatedAssetIds] = useState<Record<string, boolean>>({});
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);

  const allRiskAssets = useMemo<DoraAssetRiskPoint[]>(() => {
    const fwPoints: DoraAssetRiskPoint[] = firewalls.map((fw) => {
      const isMitigated = Boolean(mitigatedAssetIds[fw.id]);
      const nameLower = `${fw.name} ${fw.location}`.toLowerCase();

      // Determine business criticality multiplier from real asset metadata
      let role = 'Regional Perimeter Gateway';
      let baseHourlyEur = 42_000;
      if (nameLower.includes('core') || nameLower.includes('edge') || nameLower.includes('palo') || fw.throughputMbps >= 4000) {
        role = 'Core Payment & Sovereign Spine Gateway';
        baseHourlyEur = 240_000;
      } else if (nameLower.includes('dmz') || nameLower.includes('forti') || fw.throughputMbps >= 2000) {
        role = 'Clearing DMZ & API Inspection Node';
        baseHourlyEur = 125_000;
      } else if (nameLower.includes('ot') || nameLower.includes('scada') || nameLower.includes('industrial')) {
        role = 'OT/ICS Substation Protection Firewall';
        baseHourlyEur = 165_000;
      }

      // Compute threat severity 1-5 from live firewall telemetry
      let rawSeverity = 1;
      const triggers: string[] = [];
      if (fw.status === 'degraded') {
        rawSeverity += 2;
        triggers.push('Firewall state degraded');
      } else if (fw.status === 'monitoring') {
        rawSeverity += 1;
        triggers.push('Monitoring-only mode (enforcement bypassed)');
      }
      if (fw.packetLossPct >= 2.0) {
        rawSeverity += 2;
        triggers.push(`Elevated packet loss (${fw.packetLossPct.toFixed(2)}%)`);
      } else if (fw.packetLossPct >= 0.8) {
        rawSeverity += 1;
        triggers.push(`Packet loss watch (${fw.packetLossPct.toFixed(2)}%)`);
      }
      if (fw.cpuUsage >= 80 || fw.blockedToday >= 25000) {
        rawSeverity += 1;
        triggers.push(`High inspection load (CPU ${fw.cpuUsage}% · ${fw.blockedToday.toLocaleString()} blocks)`);
      }
      if (triggers.length === 0) {
        triggers.push(`Nominal enforcing posture (CPU ${fw.cpuUsage}%, Loss ${fw.packetLossPct.toFixed(2)}%)`);
      }

      const finalSeverity = Math.max(
        1,
        Math.min(5, isMitigated ? Math.max(1, rawSeverity - 2) : rawSeverity)
      ) as 1 | 2 | 3 | 4 | 5;

      // DORA RTS Art. 7 financial impact model: downtime exposure + SLA/regulatory buffer + recovery
      const expectedOutageHours = isMitigated ? 0.25 : finalSeverity >= 4 ? 4.5 : finalSeverity === 3 ? 2.2 : finalSeverity === 2 ? 0.9 : 0.35;
      const downtimeCost = Math.round(baseHourlyEur * expectedOutageHours);
      const penaltyBuffer = finalSeverity >= 4 ? Math.round(downtimeCost * 0.35) : finalSeverity === 3 ? Math.round(downtimeCost * 0.15) : 0;
      const recoveryCost = isMitigated ? 8_000 : finalSeverity * 14_000;
      const totalFinancialImpact = downtimeCost + penaltyBuffer + recoveryCost;
      const bandInfo = eurToImpactBand(totalFinancialImpact);
      const isMajor = totalFinancialImpact >= 100_000 && finalSeverity >= 3;

      return {
        id: fw.id,
        name: fw.name,
        ip: fw.ip,
        assetClass: 'Firewall Gateway',
        platform: fw.osVersion,
        businessRole: role,
        severityLevel: finalSeverity,
        severityLabel: severityToLabel(finalSeverity),
        impactBand: bandInfo.band,
        impactBandLabel: bandInfo.label,
        estimatedFinancialImpactEur: totalFinancialImpact,
        hourlyDowntimeCostEur: baseHourlyEur,
        regulatoryPenaltyBufferEur: penaltyBuffer,
        recoveryCostEur: recoveryCost,
        isDoraMajorReportable: isMajor,
        reportingSla: isMajor
          ? '4h Early Warning · 72h Intermediate (DORA Art. 19)'
          : 'Internal ICT Incident Register Only',
        liveTriggers: isMitigated
          ? ['Simulated CARP active-active failover & eBPF XDP rate-limit applied']
          : triggers,
        mitigationPlan:
          'Trigger CARP/pfsync failover (<42s RTO), enforce XDP DDoS drop table, and seal forensic pcap with SLH-DSA-256f.',
      };
    });

    const edrPoints: DoraAssetRiskPoint[] = edrSensors.map((sensor) => {
      const isMitigated = Boolean(mitigatedAssetIds[sensor.id]);
      const hostLower = sensor.hostname.toLowerCase();

      let role = 'Production Application Server';
      let baseHourlyEur = 55_000;
      if (hostLower.includes('db') || hostLower.includes('vault') || hostLower.includes('pay') || hostLower.includes('swift')) {
        role = 'Payment Settlement & Vault Database Host';
        baseHourlyEur = 290_000;
      } else if (hostLower.includes('k8s') || hostLower.includes('api') || hostLower.includes('core') || hostLower.includes('auth')) {
        role = 'Identity & Core Microservices Worker';
        baseHourlyEur = 140_000;
      } else if (hostLower.includes('scada') || hostLower.includes('ot') || hostLower.includes('plc')) {
        role = 'Industrial SCADA / Telemetry Collector';
        baseHourlyEur = 180_000;
      }

      let rawSeverity = 1;
      const triggers: string[] = [];
      const openCriticalFim = sensor.fimEvents.filter(
        (f) => (f.severity === 'critical' || f.severity === 'high') && !f.remediated
      ).length;
      const criticalSyscalls = sensor.suspiciousEvents.filter(
        (e) => e.severity === 'critical' || e.severity === 'high'
      ).length;

      if (sensor.anomalyScore >= 80 || sensor.status === 'quarantined') {
        rawSeverity = 5;
        triggers.push(`Critical EDR anomaly score (${sensor.anomalyScore}/100 · status: ${sensor.status})`);
      } else if (sensor.anomalyScore >= 60 || criticalSyscalls >= 2) {
        rawSeverity = 4;
        triggers.push(`High behavioral anomaly (${sensor.anomalyScore}/100 · ${criticalSyscalls} high-risk syscalls)`);
      } else if (sensor.anomalyScore >= 35 || openCriticalFim > 0 || sensor.status === 'warning') {
        rawSeverity = 3;
        triggers.push(`Elevated host telemetry (score ${sensor.anomalyScore} · ${openCriticalFim} open FIM drift)`);
      } else if (sensor.anomalyScore >= 18) {
        rawSeverity = 2;
        triggers.push(`Moderate background telemetry variance (score ${sensor.anomalyScore})`);
      } else {
        triggers.push(`Clean kernel posture (${sensor.kernelEngine} · score ${sensor.anomalyScore}/100)`);
      }

      const finalSeverity = Math.max(
        1,
        Math.min(5, isMitigated ? Math.max(1, rawSeverity - 2) : rawSeverity)
      ) as 1 | 2 | 3 | 4 | 5;

      const expectedOutageHours = isMitigated ? 0.3 : finalSeverity === 5 ? 6.0 : finalSeverity === 4 ? 3.5 : finalSeverity === 3 ? 1.8 : finalSeverity === 2 ? 0.7 : 0.25;
      const downtimeCost = Math.round(baseHourlyEur * expectedOutageHours);
      const penaltyBuffer = finalSeverity >= 4 ? Math.round(downtimeCost * 0.4) : finalSeverity === 3 ? Math.round(downtimeCost * 0.18) : 0;
      const recoveryCost = isMitigated ? 12_000 : finalSeverity * 22_000;
      const totalFinancialImpact = downtimeCost + penaltyBuffer + recoveryCost;
      const bandInfo = eurToImpactBand(totalFinancialImpact);
      const isMajor = totalFinancialImpact >= 100_000 && finalSeverity >= 3;

      return {
        id: sensor.id,
        name: sensor.hostname,
        ip: sensor.ip,
        assetClass: 'EDR Endpoint',
        platform: `${sensor.os} (${sensor.kernelEngine})`,
        businessRole: role,
        severityLevel: finalSeverity,
        severityLabel: severityToLabel(finalSeverity),
        impactBand: bandInfo.band,
        impactBandLabel: bandInfo.label,
        estimatedFinancialImpactEur: totalFinancialImpact,
        hourlyDowntimeCostEur: baseHourlyEur,
        regulatoryPenaltyBufferEur: penaltyBuffer,
        recoveryCostEur: recoveryCost,
        isDoraMajorReportable: isMajor,
        reportingSla: isMajor
          ? '4h Early Warning · 72h Intermediate (DORA Art. 19)'
          : 'Internal ICT Incident Register Only',
        liveTriggers: isMitigated
          ? ['Simulated kernel host isolation, volatile RAM snapshot & baseline FIM restore applied']
          : triggers,
        mitigationPlan:
          'Enforce kernel EDR quarantine, terminate malicious PID tree, capture RAM dump, and restore verified FIM hash.',
      };
    });

    return [...fwPoints, ...edrPoints].sort(
      (a, b) =>
        b.severityLevel * b.impactBand - a.severityLevel * a.impactBand ||
        b.estimatedFinancialImpactEur - a.estimatedFinancialImpactEur
    );
  }, [firewalls, edrSensors, mitigatedAssetIds]);

  const filteredAssets = useMemo(() => {
    if (assetFilter === 'firewall') return allRiskAssets.filter((a) => a.assetClass === 'Firewall Gateway');
    if (assetFilter === 'edr') return allRiskAssets.filter((a) => a.assetClass === 'EDR Endpoint');
    if (assetFilter === 'reportable') return allRiskAssets.filter((a) => a.isDoraMajorReportable);
    return allRiskAssets;
  }, [allRiskAssets, assetFilter]);

  const selectedAsset = useMemo(() => {
    if (selectedAssetId) {
      const match = filteredAssets.find((a) => a.id === selectedAssetId) || allRiskAssets.find((a) => a.id === selectedAssetId);
      if (match) return match;
    }
    return filteredAssets[0] || allRiskAssets[0] || null;
  }, [filteredAssets, allRiskAssets, selectedAssetId]);

  const summaryStats = useMemo(() => {
    const totalExposure = filteredAssets.reduce((sum, a) => sum + a.estimatedFinancialImpactEur, 0);
    const majorCount = filteredAssets.filter((a) => a.isDoraMajorReportable).length;
    const criticalHighCount = filteredAssets.filter((a) => a.severityLevel >= 4).length;
    const simulatedCount = Object.values(mitigatedAssetIds).filter(Boolean).length;
    return { totalExposure, majorCount, criticalHighCount, simulatedCount };
  }, [filteredAssets, mitigatedAssetIds]);

  const toggleMitigationSim = (assetId: string) => {
    setMitigatedAssetIds((prev) => ({ ...prev, [assetId]: !prev[assetId] }));
  };

  const handleResetSimulations = () => {
    setMitigatedAssetIds({});
  };

  const handleExportCsv = () => {
    const headers = [
      'Asset Name',
      'IP',
      'Asset Class',
      'Business Role',
      'Threat Severity (1-5)',
      'Severity Label',
      'Financial Impact Band',
      'Estimated Financial Impact (EUR)',
      'DORA Art. 18 Reportable',
      'Reporting SLA',
      'Mitigation Simulated',
    ];
    const rows = filteredAssets.map((a) => [
      `"${a.name}"`,
      a.ip,
      `"${a.assetClass}"`,
      `"${a.businessRole}"`,
      a.severityLevel,
      a.severityLabel,
      `"${a.impactBandLabel}"`,
      a.estimatedFinancialImpactEur,
      a.isDoraMajorReportable ? 'YES' : 'NO',
      `"${a.reportingSla}"`,
      mitigatedAssetIds[a.id] ? 'YES' : 'NO',
    ]);
    const csv = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-DORA-Risk-Impact-Matrix-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="DORA Incident Readiness Threat Severity vs Financial Impact Matrix"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header Row */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-amber-400 font-semibold">DORA EU 2022/2554 · Art. 18 &amp; 19</span>
            <span aria-hidden="true">·</span>
            <span>RTS EU 2024/1772 Materiality Threshold (€100k)</span>
          </div>
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0" />
            <span>DORA Incident Readiness Matrix — Threat Severity vs. Financial Impact</span>
          </h2>
          <p className="text-xs text-slate-400">
            Plots every managed firewall and EDR host by live threat severity against estimated financial impact to determine statutory 4-hour Early Warning obligations.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Asset Filter Buttons */}
          <div className="flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-[11px] font-mono">
            {(
              [
                { id: 'all', label: `All (${allRiskAssets.length})` },
                { id: 'firewall', label: 'Firewalls' },
                { id: 'edr', label: 'EDR Hosts' },
                { id: 'reportable', label: 'DORA Major' },
              ] as const
            ).map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setAssetFilter(f.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  assetFilter === f.id
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>

          {summaryStats.simulatedCount > 0 && (
            <button
              type="button"
              onClick={handleResetSimulations}
              className="px-2.5 py-1.5 text-xs font-mono text-amber-300 bg-amber-950/40 hover:bg-amber-950/70 border border-amber-800/80 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Reset {summaryStats.simulatedCount} Simulation{summaryStats.simulatedCount > 1 ? 's' : ''}
            </button>
          )}

          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSV</span>
          </button>
        </div>
      </div>

      {/* Quantitative Exposure Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <Euro className="w-3.5 h-3.5 text-cyan-400" />
            <span>Aggregate Value at Risk</span>
          </div>
          <div className="text-xl font-bold tabular-nums text-slate-100">
            {formatEurCompact(summaryStats.totalExposure)}
          </div>
          <div className="text-[10px] text-slate-500">
            Across {filteredAssets.length} plotted asset{filteredAssets.length === 1 ? '' : 's'}
          </div>
        </div>

        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
            <span>DORA Art. 18 Major Assets</span>
          </div>
          <div
            className={`text-xl font-bold tabular-nums ${
              summaryStats.majorCount > 0 ? 'text-amber-400' : 'text-emerald-400'
            }`}
          >
            {summaryStats.majorCount}{' '}
            <span className="text-xs font-normal text-slate-400">
              / {filteredAssets.length}
            </span>
          </div>
          <div className="text-[10px] text-slate-500">≥ €100k impact &amp; Elevated+ severity</div>
        </div>

        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
            <span>High / Critical Severity</span>
          </div>
          <div
            className={`text-xl font-bold tabular-nums ${
              summaryStats.criticalHighCount > 0 ? 'text-red-400' : 'text-emerald-400'
            }`}
          >
            {summaryStats.criticalHighCount}
          </div>
          <div className="text-[10px] text-slate-500">Requires immediate SOAR containment</div>
        </div>

        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-emerald-400" />
            <span>Early Warning SLA</span>
          </div>
          <div className="text-xl font-bold tabular-nums text-emerald-400">4h / 72h</div>
          <div className="text-[10px] text-slate-500">BaFin · ACPR · EBA Art. 19 window</div>
        </div>
      </div>

      {/* Main Split: 5x5 DORA Risk Matrix + Selected Asset Financial Breakdown */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        {/* Left: 5x5 Interactive Matrix */}
        <div className="xl:col-span-8 bg-slate-950/80 border border-slate-800 rounded-lg p-4 space-y-3 overflow-x-auto">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
            <span>Y-Axis: Live Threat Severity (1–5) · X-Axis: Potential Financial Impact per Asset</span>
            <span className="text-amber-400">B3–B5 = DORA €100k Major Incident Zone</span>
          </div>

          <div className="min-w-[600px]">
            {/* Column Headers */}
            <div className="grid grid-cols-[112px_repeat(5,minmax(0,1fr))] gap-1.5 mb-1.5">
              <div className="text-[10px] font-mono text-slate-500 flex items-end pb-1">
                Severity \ Impact
              </div>
              {IMPACT_COLS.map((col) => (
                <div
                  key={col.band}
                  className={`px-2 py-1.5 rounded-md border text-center font-mono ${
                    col.majorThreshold
                      ? 'bg-amber-950/20 border-amber-900/50 text-amber-300'
                      : 'bg-slate-900/80 border-slate-800 text-slate-300'
                  }`}
                >
                  <div className="text-[11px] font-bold">{col.range}</div>
                  <div className="text-[9px] text-slate-400">
                    {col.majorThreshold ? 'Art. 18 Major' : 'Internal Log'}
                  </div>
                </div>
              ))}
            </div>

            {/* Matrix Rows */}
            <div className="space-y-1.5">
              {SEVERITY_ROWS.map((row) => (
                <div
                  key={row.level}
                  className="grid grid-cols-[112px_repeat(5,minmax(0,1fr))] gap-1.5 items-stretch"
                >
                  {/* Row Label */}
                  <div className="px-2.5 py-2 rounded-md bg-slate-900/80 border border-slate-800 flex flex-col justify-center font-mono">
                    <span
                      className={`text-xs font-bold ${
                        row.level === 5
                          ? 'text-red-400'
                          : row.level === 4
                            ? 'text-amber-400'
                            : row.level === 3
                              ? 'text-cyan-300'
                              : 'text-slate-300'
                      }`}
                    >
                      {row.level} · {row.label}
                    </span>
                    <span className="text-[9px] text-slate-500">Severity</span>
                  </div>

                  {/* 5 Impact Cells */}
                  {IMPACT_COLS.map((col) => {
                    const cellAssets = filteredAssets.filter(
                      (a) => a.severityLevel === row.level && a.impactBand === col.band
                    );
                    const isMajorQuadrant = row.level >= 3 && col.majorThreshold;

                    return (
                      <div
                        key={`${row.level}-${col.band}`}
                        className={`min-h-[68px] p-1.5 rounded-md border transition-colors flex flex-col justify-between gap-1 ${getMatrixCellTone(
                          row.level,
                          col.band
                        )}`}
                      >
                        {cellAssets.length === 0 ? (
                          <div className="h-full flex items-center justify-center text-[10px] font-mono text-slate-700 select-none">
                            {isMajorQuadrant ? '·' : '—'}
                          </div>
                        ) : (
                          <div className="flex flex-col gap-1">
                            {cellAssets.map((asset) => {
                              const isSelected = selectedAsset?.id === asset.id;
                              const isSim = Boolean(mitigatedAssetIds[asset.id]);
                              return (
                                <button
                                  key={asset.id}
                                  type="button"
                                  onClick={() => setSelectedAssetId(asset.id)}
                                  className={`w-full text-left px-1.5 py-1 rounded text-[10px] font-mono transition-colors border truncate flex items-center justify-between gap-1 ${
                                    isSelected
                                      ? 'bg-cyan-400 text-slate-950 border-cyan-300 font-bold'
                                      : isSim
                                        ? 'bg-emerald-950/90 text-emerald-300 border-emerald-700/80 hover:border-emerald-400'
                                        : 'bg-slate-900/95 text-slate-100 border-slate-700 hover:border-cyan-400'
                                  }`}
                                  title={`${asset.name} — ${formatEurCompact(asset.estimatedFinancialImpactEur)}`}
                                >
                                  <span className="truncate">{asset.name}</span>
                                  <span className="tabular-nums shrink-0 opacity-85">
                                    {formatEurCompact(asset.estimatedFinancialImpactEur)}
                                  </span>
                                </button>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              ))}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-400">
            <span>Select any plotted asset to inspect DORA Art. 18 financial materiality &amp; simulate containment.</span>
            <span className="tabular-nums">
              Showing {filteredAssets.length} of {allRiskAssets.length} assets
            </span>
          </div>
        </div>

        {/* Right: Selected Asset DORA Materiality Inspector */}
        <div className="xl:col-span-4 bg-slate-950/80 border border-slate-800 rounded-lg p-4 flex flex-col justify-between space-y-4">
          {selectedAsset ? (
            <>
              <div className="space-y-4">
                <div className="pb-3 border-b border-slate-800/80 space-y-1">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="inline-flex items-center gap-1 text-cyan-400">
                      {selectedAsset.assetClass === 'Firewall Gateway' ? (
                        <Server className="w-3.5 h-3.5" />
                      ) : (
                        <Cpu className="w-3.5 h-3.5" />
                      )}
                      <span>{selectedAsset.assetClass}</span>
                    </span>
                    <span
                      className={`inline-flex items-center gap-1 font-semibold ${
                        selectedAsset.isDoraMajorReportable ? 'text-amber-400' : 'text-emerald-400'
                      }`}
                    >
                      {selectedAsset.isDoraMajorReportable ? (
                        <AlertTriangle className="w-3 h-3" />
                      ) : (
                        <CheckCircle2 className="w-3 h-3" />
                      )}
                      <span>
                        {selectedAsset.isDoraMajorReportable ? 'DORA MAJOR' : 'BELOW THRESHOLD'}
                      </span>
                    </span>
                  </div>
                  <h3 className="text-sm font-bold text-slate-100 font-mono">
                    {selectedAsset.name}
                  </h3>
                  <div className="text-[11px] text-slate-400">
                    {selectedAsset.businessRole} · {selectedAsset.ip}
                  </div>
                </div>

                {/* Key Coordinates */}
                <div className="grid grid-cols-2 gap-2.5 font-mono">
                  <div className="p-3 rounded-lg bg-slate-900/90 border border-slate-800">
                    <div className="text-[10px] text-slate-400">Threat Severity</div>
                    <div
                      className={`text-base font-bold tabular-nums mt-0.5 ${
                        selectedAsset.severityLevel >= 4
                          ? 'text-red-400'
                          : selectedAsset.severityLevel === 3
                            ? 'text-amber-400'
                            : 'text-emerald-400'
                      }`}
                    >
                      {selectedAsset.severityLevel}/5 · {selectedAsset.severityLabel}
                    </div>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-900/90 border border-slate-800">
                    <div className="text-[10px] text-slate-400">Potential Impact</div>
                    <div className="text-base font-bold tabular-nums text-slate-100 mt-0.5">
                      {formatEurCompact(selectedAsset.estimatedFinancialImpactEur)}
                    </div>
                  </div>
                </div>

                {/* Financial Exposure Breakdown (DORA RTS Art. 7) */}
                <div className="space-y-2 text-xs">
                  <div className="text-[11px] font-mono text-slate-400">
                    DORA RTS Art. 7 Financial Breakdown
                  </div>
                  <div className="divide-y divide-slate-800/80 font-mono text-[11px]">
                    <div className="py-1.5 flex items-center justify-between">
                      <span className="text-slate-400">Hourly Disruption Rate</span>
                      <span className="text-slate-200 tabular-nums">
                        {formatEurCompact(selectedAsset.hourlyDowntimeCostEur)}/hr
                      </span>
                    </div>
                    <div className="py-1.5 flex items-center justify-between">
                      <span className="text-slate-400">Regulatory &amp; SLA Buffer</span>
                      <span className="text-slate-200 tabular-nums">
                        {formatEurCompact(selectedAsset.regulatoryPenaltyBufferEur)}
                      </span>
                    </div>
                    <div className="py-1.5 flex items-center justify-between">
                      <span className="text-slate-400">Forensic Recovery Cost</span>
                      <span className="text-slate-200 tabular-nums">
                        {formatEurCompact(selectedAsset.recoveryCostEur)}
                      </span>
                    </div>
                    <div className="py-1.5 flex items-center justify-between">
                      <span className="text-slate-400">Reporting Window</span>
                      <span className="text-cyan-300 text-right">{selectedAsset.reportingSla}</span>
                    </div>
                  </div>
                </div>

                {/* Live Telemetry Triggers */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-mono text-slate-400">Live Telemetry Triggers</div>
                  <ul className="space-y-1 text-xs text-slate-300">
                    {selectedAsset.liveTriggers.map((tr, i) => (
                      <li key={i} className="leading-relaxed">
                        • {tr}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              {/* Interactive Containment Simulation Button */}
              <div className="pt-3 border-t border-slate-800/80 space-y-2">
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  {selectedAsset.mitigationPlan}
                </p>
                <button
                  type="button"
                  onClick={() => toggleMitigationSim(selectedAsset.id)}
                  className={`w-full inline-flex items-center justify-center gap-2 px-3.5 py-2 text-xs font-mono font-semibold rounded-lg transition-colors ${
                    mitigatedAssetIds[selectedAsset.id]
                      ? 'bg-slate-800 text-slate-200 hover:bg-slate-700 border border-slate-700'
                      : 'bg-emerald-400 text-slate-950 hover:bg-emerald-300'
                  }`}
                >
                  <SlidersHorizontal className="w-3.5 h-3.5" />
                  <span>
                    {mitigatedAssetIds[selectedAsset.id]
                      ? 'Restore Unmitigated Risk Posture'
                      : 'Simulate Automated Containment'}
                  </span>
                </button>
              </div>
            </>
          ) : (
            <div className="h-full flex flex-col items-center justify-center text-center py-10 space-y-2">
              <CheckCircle2 className="w-6 h-6 text-emerald-400" />
              <div className="text-sm font-semibold text-slate-200">
                No Assets Match Current Filter
              </div>
              <p className="text-xs text-slate-400 max-w-xs">
                Zero assets currently exceed the DORA Art. 18 major incident threshold under this filter.
              </p>
              <button
                type="button"
                onClick={() => setAssetFilter('all')}
                className="mt-1 px-3 py-1.5 text-xs font-mono text-cyan-300 bg-slate-900 border border-slate-700 rounded-lg hover:bg-slate-800"
              >
                Show All Fleet Assets
              </button>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
