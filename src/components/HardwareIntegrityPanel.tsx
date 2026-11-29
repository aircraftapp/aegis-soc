import React, { useMemo, useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  ShieldBan,
  RefreshCw,
  Search,
  Cpu,
  Shield,
  Wrench,
  Terminal,
  ExternalLink,
  CheckCircle2,
} from 'lucide-react';
import {
  FirmwareSbomRecord,
  QuarantineExecutionResult,
} from '../utils/firmwareIntegrity';

interface HardwareIntegrityPanelProps {
  records: FirmwareSbomRecord[];
  isRescanning: boolean;
  lastRescanRootHash: string | null;
  lastRescanUtc: string | null;
  quarantiningAssetId: string | null;
  latestPlaybookRun: {
    assetName: string;
    result: QuarantineExecutionResult;
  } | null;
  onRescanAll: () => void;
  onQuarantineAsset: (record: FirmwareSbomRecord) => void;
  onSimulateTamper: (assetId: string) => void;
  onRestoreGoldenImage: (assetId: string) => void;
  onInspectPlaybook?: (playbookId: string) => void;
  highlightedAssetId?: string | null;
}

export const HardwareIntegrityPanel: React.FC<HardwareIntegrityPanelProps> = ({
  records,
  isRescanning,
  lastRescanRootHash,
  lastRescanUtc,
  quarantiningAssetId,
  latestPlaybookRun,
  onRescanAll,
  onQuarantineAsset,
  onSimulateTamper,
  onRestoreGoldenImage,
  onInspectPlaybook,
  highlightedAssetId,
}) => {
  const [filterScope, setFilterScope] = useState<'ALL' | 'FIREWALL' | 'EDR_SENSOR' | 'TAMPERED'>('ALL');
  const [searchQuery, setSearchQuery] = useState('');

  const verifiedCount = useMemo(
    () => records.filter((r) => r.deployedObservedSha256 === r.trustedManufacturerSha256).length,
    [records]
  );
  const tamperedCount = records.length - verifiedCount;
  const quarantinedCount = useMemo(
    () => records.filter((r) => r.isQuarantined).length,
    [records]
  );
  const firewallCount = useMemo(
    () => records.filter((r) => r.assetKind === 'FIREWALL').length,
    [records]
  );
  const edrCount = useMemo(
    () => records.filter((r) => r.assetKind === 'EDR_SENSOR').length,
    [records]
  );

  const filteredDevices = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return records.filter((rec) => {
      const isTampered = rec.deployedObservedSha256 !== rec.trustedManufacturerSha256;
      if (filterScope === 'FIREWALL' && rec.assetKind !== 'FIREWALL') return false;
      if (filterScope === 'EDR_SENSOR' && rec.assetKind !== 'EDR_SENSOR') return false;
      if (filterScope === 'TAMPERED' && !isTampered) return false;
      if (!q) return true;
      return (
        rec.assetName.toLowerCase().includes(q) ||
        rec.hardwareModel.toLowerCase().includes(q) ||
        rec.firmwareVersion.toLowerCase().includes(q) ||
        rec.platform.toLowerCase().includes(q)
      );
    });
  }, [records, filterScope, searchQuery]);

  return (
    <section
      id="hardware-integrity-panel"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Panel Header with Rescan Action */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-0.5">
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>Hardware Integrity</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Live cryptographic verification of deployed firewall appliances and EDR hardware sensors against trusted SBOM SHA-256 firmware hashes stored in state.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          {lastRescanUtc && (
            <div className="text-[11px] font-mono text-slate-400 tabular-nums">
              Last scan: {lastRescanUtc.slice(11, 19)} UTC
            </div>
          )}
          <button
            type="button"
            disabled={isRescanning}
            onClick={onRescanAll}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRescanning ? 'animate-spin' : ''}`} />
            <span>{isRescanning ? 'Rescanning Hashes...' : 'Rescan'}</span>
          </button>
        </div>
      </div>

      {/* Flat Single-Elevation Integrity Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-800 rounded-lg bg-slate-950 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Monitored Hardware Devices</div>
          <div className="text-xl font-bold font-mono tabular-nums text-slate-100 mt-0.5">
            {records.length}
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            {firewallCount} Firewalls · {edrCount} EDR Sensors
          </div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Integrity Verified</div>
          <div className="text-xl font-bold font-mono tabular-nums text-emerald-400 mt-0.5">
            {verifiedCount}
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            Exact SBOM SHA-256 match
          </div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Tampered Firmware</div>
          <div
            className={`text-xl font-bold font-mono tabular-nums mt-0.5 ${
              tamperedCount > 0 ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            {tamperedCount}
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            {tamperedCount > 0 ? 'Hash mismatch flagged' : 'Zero unauthorized drift'}
          </div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Quarantined Assets</div>
          <div
            className={`text-xl font-bold font-mono tabular-nums mt-0.5 ${
              quarantinedCount > 0 ? 'text-amber-300' : 'text-slate-300'
            }`}
          >
            {quarantinedCount}
          </div>
          <div className="text-[11px] font-mono text-slate-400 truncate">
            {lastRescanRootHash
              ? `Attestation: ${lastRescanRootHash.slice(0, 14)}...`
              : 'VLAN 999 SOAR isolation'}
          </div>
        </div>
      </div>

      {/* Filter Controls & Search */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
          {[
            { id: 'ALL', label: `All (${records.length})` },
            { id: 'FIREWALL', label: `Firewalls (${firewallCount})` },
            { id: 'EDR_SENSOR', label: `EDR Sensors (${edrCount})` },
            { id: 'TAMPERED', label: `Tampered (${tamperedCount})` },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilterScope(tab.id as typeof filterScope)}
              className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                filterScope === tab.id
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative min-w-[240px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter device, model, or firmware..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Hardware Integrity Table */}
      <div className="overflow-x-auto border border-slate-800 rounded-lg bg-slate-950">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
              <th className="py-2.5 px-3.5">Hardware Device</th>
              <th className="py-2.5 px-3.5">Current Firmware Version</th>
              <th className="py-2.5 px-3.5">SBOM SHA-256 Digest</th>
              <th className="py-2.5 px-3.5">Integrity Status</th>
              <th className="py-2.5 px-3.5 text-right">Response Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {isRescanning ? (
              Array.from({ length: Math.min(4, Math.max(2, filteredDevices.length)) }).map((_, i) => (
                <tr key={`skeleton-${i}`} className="animate-pulse">
                  <td className="py-3 px-3.5">
                    <div className="h-3.5 w-36 bg-slate-800 rounded" />
                    <div className="h-2.5 w-24 bg-slate-900 rounded mt-1.5" />
                  </td>
                  <td className="py-3 px-3.5">
                    <div className="h-3.5 w-32 bg-slate-800 rounded" />
                  </td>
                  <td className="py-3 px-3.5">
                    <div className="h-3.5 w-44 bg-slate-800 rounded" />
                  </td>
                  <td className="py-3 px-3.5">
                    <div className="h-3.5 w-20 bg-slate-800 rounded" />
                  </td>
                  <td className="py-3 px-3.5 text-right">
                    <div className="h-6 w-24 bg-slate-800 rounded ml-auto" />
                  </td>
                </tr>
              ))
            ) : filteredDevices.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-8 px-4 text-center text-slate-400">
                  No firewall or EDR hardware devices match the active filter.
                </td>
              </tr>
            ) : (
              filteredDevices.map((rec) => {
                const isTampered =
                  rec.deployedObservedSha256 !== rec.trustedManufacturerSha256;
                const isQuarantining = quarantiningAssetId === rec.assetId;
                const isHighlighted = highlightedAssetId === rec.assetId;

                return (
                  <tr
                    key={rec.assetId}
                    className={`transition-colors ${
                      isHighlighted
                        ? 'bg-cyan-950/30'
                        : isTampered
                          ? 'bg-rose-950/20 hover:bg-rose-950/30'
                          : 'hover:bg-slate-900/60'
                    }`}
                  >
                    {/* Device Name & Type */}
                    <td className="py-3 px-3.5">
                      <div className="flex items-center gap-2">
                        {rec.assetKind === 'FIREWALL' ? (
                          <Shield className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                        ) : (
                          <Cpu className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                        )}
                        <span className="font-semibold text-slate-100 whitespace-nowrap">
                          {rec.assetName}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5 flex items-center gap-1.5">
                        <span>{rec.assetKind === 'FIREWALL' ? 'Firewall' : 'EDR Sensor'}</span>
                        <span aria-hidden="true">·</span>
                        <span className="truncate max-w-[220px]">{rec.hardwareModel}</span>
                      </div>
                    </td>

                    {/* Current Firmware Version */}
                    <td className="py-3 px-3.5 font-mono tabular-nums">
                      <div className="text-slate-100 font-medium whitespace-nowrap">
                        {rec.firmwareVersion}
                      </div>
                      <div className="text-[10px] text-slate-400">
                        {rec.bomFormat} · {rec.tpmPcrBaseline}
                      </div>
                    </td>

                    {/* SBOM Hash State */}
                    <td className="py-3 px-3.5 font-mono tabular-nums text-[11px]">
                      <div className={isTampered ? 'text-rose-300 font-semibold' : 'text-slate-300'}>
                        Obs: {rec.deployedObservedSha256.slice(0, 18)}...
                      </div>
                      <div className="text-[10px] text-slate-500">
                        Ref: {rec.trustedManufacturerSha256.slice(0, 18)}...
                      </div>
                    </td>

                    {/* Integrity Status Indicator (Verified / Tampered) */}
                    <td className="py-3 px-3.5 whitespace-nowrap">
                      {isTampered ? (
                        <div className="space-y-0.5">
                          <div className="inline-flex items-center gap-1.5 font-mono font-bold text-rose-400">
                            <ShieldAlert className="w-4 h-4 shrink-0" />
                            <span>Tampered</span>
                          </div>
                          {rec.isQuarantined && (
                            <div className="text-[10px] font-mono text-amber-300">
                              Quarantined · VLAN 999
                            </div>
                          )}
                        </div>
                      ) : (
                        <div className="space-y-0.5">
                          <div className="inline-flex items-center gap-1.5 font-mono font-semibold text-emerald-400">
                            <ShieldCheck className="w-4 h-4 shrink-0" />
                            <span>Verified</span>
                          </div>
                          <div className="text-[10px] font-mono text-slate-500 tabular-nums">
                            {rec.lastVerifiedUtc.slice(11, 19)} UTC
                          </div>
                        </div>
                      )}
                    </td>

                    {/* Actions */}
                    <td className="py-3 px-3.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center justify-end gap-2">
                        {isTampered ? (
                          <>
                            {!rec.isQuarantined ? (
                              <button
                                type="button"
                                disabled={isQuarantining}
                                onClick={() => onQuarantineAsset(rec)}
                                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-500 hover:bg-rose-400 disabled:opacity-60 text-slate-950 text-[11px] font-bold transition-colors whitespace-nowrap cursor-pointer"
                              >
                                {isQuarantining ? (
                                  <RefreshCw className="w-3 h-3 animate-spin" />
                                ) : (
                                  <ShieldBan className="w-3 h-3" />
                                )}
                                <span>{isQuarantining ? 'Isolating...' : 'Quarantine Asset'}</span>
                              </button>
                            ) : (
                              rec.isolationPlaybookId &&
                              onInspectPlaybook && (
                                <button
                                  type="button"
                                  onClick={() => onInspectPlaybook(rec.isolationPlaybookId!)}
                                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-[11px] font-mono transition-colors whitespace-nowrap cursor-pointer"
                                >
                                  <ExternalLink className="w-3 h-3" />
                                  <span>Playbook</span>
                                </button>
                              )
                            )}
                            <button
                              type="button"
                              onClick={() => onRestoreGoldenImage(rec.assetId)}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-[11px] font-semibold transition-colors whitespace-nowrap cursor-pointer"
                            >
                              <Wrench className="w-3 h-3" />
                              <span>Restore</span>
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            onClick={() => onSimulateTamper(rec.assetId)}
                            className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-rose-950 border border-slate-800 hover:border-rose-700 text-slate-400 hover:text-rose-300 text-[11px] font-mono transition-colors whitespace-nowrap cursor-pointer"
                          >
                            Test Tamper
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Latest Automated Isolation Playbook Execution Trace */}
      {latestPlaybookRun && (
        <div className="p-4 rounded-lg bg-slate-950 border border-emerald-800/70 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2.5 border-b border-slate-800">
            <div className="flex items-center gap-2 text-xs">
              <Terminal className="w-4 h-4 text-emerald-400 shrink-0" />
              <span className="font-bold text-slate-100">
                Isolation Playbook Executed: {latestPlaybookRun.assetName}
              </span>
              <span className="text-slate-500" aria-hidden="true">·</span>
              <span className="font-mono text-cyan-300">{latestPlaybookRun.result.playbookId}</span>
              <span className="text-slate-500" aria-hidden="true">·</span>
              <span className="font-mono text-emerald-400">{latestPlaybookRun.result.vlanId}</span>
            </div>

            {onInspectPlaybook && (
              <button
                type="button"
                onClick={() => onInspectPlaybook(latestPlaybookRun.result.playbookId)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-[11px] font-mono transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ExternalLink className="w-3.5 h-3.5" />
                <span>Open in SOAR Center</span>
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 font-mono text-[11px]">
            {latestPlaybookRun.result.executedSteps.map((step) => (
              <div
                key={step.stepNumber}
                className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-200 font-semibold">
                    0{step.stepNumber}. {step.name}
                  </span>
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                </div>
                <div className="text-[10px] text-cyan-300/90 truncate" title={step.command}>
                  $ {step.command}
                </div>
                <div className="text-[10px] text-slate-400 leading-relaxed">
                  {step.result}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
};
