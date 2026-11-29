import React from 'react';
import {
  ShieldAlert,
  ShieldBan,
  CheckCircle2,
  ExternalLink,
  RefreshCw,
  Wrench,
} from 'lucide-react';
import { FirmwareSbomRecord } from '../utils/firmwareIntegrity';

interface FirmwareTamperAlertBannerProps {
  tamperedRecords: FirmwareSbomRecord[];
  quarantiningAssetId: string | null;
  onQuarantineAsset: (record: FirmwareSbomRecord) => void;
  onRestoreGoldenImage: (assetId: string) => void;
  onInspectPlaybook?: (playbookId: string) => void;
  onJumpToIntegrity?: (assetId: string) => void;
}

export const FirmwareTamperAlertBanner: React.FC<FirmwareTamperAlertBannerProps> = ({
  tamperedRecords,
  quarantiningAssetId,
  onQuarantineAsset,
  onRestoreGoldenImage,
  onInspectPlaybook,
  onJumpToIntegrity,
}) => {
  if (tamperedRecords.length === 0) return null;

  const activeUnquarantinedCount = tamperedRecords.filter((r) => !r.isQuarantined).length;

  return (
    <section
      role="alert"
      aria-live="assertive"
      className="bg-rose-950/70 border border-rose-700/80 rounded-xl p-4 sm:p-5 space-y-4"
    >
      {/* Top Urgent Alert Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-rose-800/70">
        <div className="flex items-start gap-3 min-w-0">
          <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          <div className="space-y-0.5 min-w-0">
            <h2 className="text-sm sm:text-base font-bold text-rose-100">
              Urgent: Firmware Tamper Detected
            </h2>
            <p className="text-xs text-rose-200/90 leading-relaxed">
              SHA-256 integrity verification detected unauthorized firmware hash mismatches on{' '}
              <span className="font-mono font-semibold tabular-nums text-white">
                {tamperedRecords.length}
              </span>{' '}
              hardware {tamperedRecords.length === 1 ? 'device' : 'devices'}.{' '}
              {activeUnquarantinedCount > 0 ? (
                <span>
                  <span className="font-mono font-semibold tabular-nums text-rose-100">
                    {activeUnquarantinedCount}
                  </span>{' '}
                  {activeUnquarantinedCount === 1 ? 'device requires' : 'devices require'} immediate isolation via the automated SOAR quarantine playbook.
                </span>
              ) : (
                <span className="text-emerald-300 font-medium">
                  All tampered devices are currently isolated in Quarantine VLAN 999 pending signed golden image re-flash.
                </span>
              )}
            </p>
          </div>
        </div>

        {tamperedRecords.length === 1 && !tamperedRecords[0].isQuarantined && (
          <button
            type="button"
            disabled={quarantiningAssetId === tamperedRecords[0].assetId}
            onClick={() => onQuarantineAsset(tamperedRecords[0])}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-rose-500 hover:bg-rose-400 disabled:opacity-60 text-slate-950 text-xs font-bold transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {quarantiningAssetId === tamperedRecords[0].assetId ? (
              <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <ShieldBan className="w-3.5 h-3.5" />
            )}
            <span>
              {quarantiningAssetId === tamperedRecords[0].assetId
                ? 'Running Isolation Playbook...'
                : 'Quarantine Asset'}
            </span>
          </button>
        )}
      </div>

      {/* Affected Devices List with Per-Device Quarantine Asset Controls */}
      <div className="divide-y divide-rose-900/70">
        {tamperedRecords.map((rec) => {
          const isExecuting = quarantiningAssetId === rec.assetId;
          return (
            <div
              key={rec.assetId}
              className="py-3 first:pt-0 last:pb-0 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
            >
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => onJumpToIntegrity?.(rec.assetId)}
                    className="font-bold text-white hover:text-cyan-300 transition-colors text-left"
                  >
                    {rec.assetName}
                  </button>
                  <span className="text-rose-400" aria-hidden="true">·</span>
                  <span className="font-mono text-rose-200">{rec.hardwareModel}</span>
                  <span className="text-rose-400" aria-hidden="true">·</span>
                  <span className="font-mono text-rose-200 tabular-nums">{rec.firmwareVersion}</span>
                  <span className="text-rose-400" aria-hidden="true">·</span>
                  <span className="font-mono text-rose-300 font-semibold">{rec.tpmPcrBaseline}</span>
                </div>

                <div className="text-[11px] font-mono text-rose-200/80 flex flex-wrap items-center gap-x-3 gap-y-0.5 tabular-nums">
                  <span>
                    Expected SHA-256:{' '}
                    <span className="text-emerald-300">{rec.trustedManufacturerSha256.slice(0, 20)}...</span>
                  </span>
                  <span>
                    Observed SHA-256:{' '}
                    <span className="text-rose-300 font-semibold">{rec.deployedObservedSha256.slice(0, 20)}...</span>
                  </span>
                </div>

                {rec.tamperDetail && (
                  <p className="text-[11px] text-rose-200/85 leading-relaxed">
                    {rec.tamperDetail}
                  </p>
                )}

                {rec.isQuarantined && (
                  <div className="text-[11px] font-mono text-emerald-300 flex flex-wrap items-center gap-x-2 gap-y-0.5 pt-0.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    <span>
                      Isolated in Quarantine VLAN 999 · Playbook {rec.isolationPlaybookId || 'PB-ISOLATE'} executed
                      {rec.quarantinedAtUtc ? ` at ${rec.quarantinedAtUtc.slice(11, 19)} UTC` : ''}
                    </span>
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                {!rec.isQuarantined ? (
                  <button
                    type="button"
                    disabled={isExecuting}
                    onClick={() => onQuarantineAsset(rec)}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-rose-500 hover:bg-rose-400 disabled:opacity-60 text-slate-950 text-xs font-bold transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    {isExecuting ? (
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <ShieldBan className="w-3.5 h-3.5" />
                    )}
                    <span>{isExecuting ? 'Isolating Device...' : 'Quarantine Asset'}</span>
                  </button>
                ) : (
                  <>
                    {rec.isolationPlaybookId && onInspectPlaybook && (
                      <button
                        type="button"
                        onClick={() => onInspectPlaybook(rec.isolationPlaybookId!)}
                        className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        <ExternalLink className="w-3.5 h-3.5" />
                        <span>View Playbook</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => onRestoreGoldenImage(rec.assetId)}
                      className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <Wrench className="w-3.5 h-3.5" />
                      <span>Re-Flash Golden Image</span>
                    </button>
                  </>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
};
