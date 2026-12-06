import React, { useState, useRef, useEffect } from 'react';
import { Clock, Copy, Check, Radio, ShieldCheck, ChevronDown } from 'lucide-react';
import { useZuluClock } from '../utils/zuluTime';

interface ZuluSyncClockProps {
  onOpenTimingWatch?: () => void;
}

const DISTRIBUTED_NODE_SYNC_BASELINE = [
  { domain: 'Perimeter Firewalls (OpenBSD PF / XDP)', offsetNs: '±9.2 ns', stratum: 'Stratum-1' },
  { domain: 'OpenStack Controllers (Nova · Neutron · Cinder)', offsetNs: '±11.8 ns', stratum: 'Stratum-1' },
  { domain: 'EDR / XDR Kernel Sensors', offsetNs: '±14.1 ns', stratum: 'Stratum-1' },
  { domain: 'Forensic Evidence & SIEM Vault', offsetNs: '±6.4 ns', stratum: 'Stratum-1' },
] as const;

export const ZuluSyncClock: React.FC<ZuluSyncClockProps> = ({ onOpenTimingWatch }) => {
  const zuluClock = useZuluClock();
  const [displayMode, setDisplayMode] = useState<'zulu' | 'dtg'>('zulu');
  const [isOpen, setIsOpen] = useState(false);
  const [copiedStamp, setCopiedStamp] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!isOpen) return;
    const onPointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setIsOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setIsOpen(false);
    };
    document.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [isOpen]);

  const forensicStamp = `${zuluClock.isoZulu} | ${zuluClock.natoDtg}`;

  const handleCopyStamp = () => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(forensicStamp);
    }
    setCopiedStamp(true);
    window.setTimeout(() => setCopiedStamp(false), 1800);
  };

  return (
    <div ref={containerRef} className="relative shrink-0">
      <button
        type="button"
        onClick={() => setIsOpen((prev) => !prev)}
        aria-expanded={isOpen}
        aria-haspopup="dialog"
        aria-label={`Global Zulu sync clock ${displayMode === 'dtg' ? zuluClock.natoDtg : zuluClock.zuluTime}`}
        title={`Global UTC/Zulu Temporal Baseline — ${forensicStamp} (Click for sync details & format)`}
        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 hover:border-cyan-500/50 text-[11px] font-mono tabular-nums text-cyan-300 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
      >
        <Clock className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
        <span className="font-semibold">
          {displayMode === 'dtg' ? zuluClock.natoDtg : zuluClock.zuluTime}
        </span>
        <span className="hidden xl:inline text-[10px] text-slate-400 font-normal">UTC</span>
        <ChevronDown className="w-3 h-3 text-slate-500 hidden sm:inline shrink-0" />
      </button>

      {isOpen && (
        <div
          role="dialog"
          aria-label="Global Zulu UTC Temporal Synchronization"
          className="absolute right-0 top-full mt-2 w-80 sm:w-96 rounded-xl bg-slate-950 border border-slate-700/90 shadow-2xl p-4 z-50 space-y-3.5"
        >
          {/* Header */}
          <div className="flex items-start justify-between gap-2 pb-2.5 border-b border-slate-800">
            <div>
              <div className="text-xs font-semibold text-slate-100">
                Global Zulu / UTC Temporal Baseline
              </div>
              <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                PTP IEEE 1588v2 Stratum-1 · Synchronized
              </div>
            </div>
            <span className="text-[11px] font-mono text-emerald-300 flex items-center gap-1 shrink-0">
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Locked</span>
            </span>
          </div>

          {/* Primary Readouts */}
          <div className="grid grid-cols-2 gap-2.5 font-mono">
            <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
              <div className="text-[10px] text-slate-400">24h Zulu Time</div>
              <div className="text-base font-bold text-cyan-300 tabular-nums mt-0.5">
                {zuluClock.zuluTime}
              </div>
            </div>
            <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
              <div className="text-[10px] text-slate-400">NATO ACP-121 DTG</div>
              <div className="text-sm font-bold text-slate-100 tabular-nums mt-1">
                {zuluClock.natoDtg}
              </div>
            </div>
          </div>

          {/* ISO-8601 Forensic Stamp & Copy */}
          <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="text-[10px] font-mono text-slate-400">Standardized Log Reference</div>
              <div className="text-[11px] font-mono text-slate-200 tabular-nums truncate mt-0.5">
                {zuluClock.isoZulu}
              </div>
            </div>
            <button
              type="button"
              onClick={handleCopyStamp}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 shrink-0 cursor-pointer"
            >
              {copiedStamp ? (
                <>
                  <Check className="w-3 h-3 text-emerald-400" />
                  <span className="text-emerald-300">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3 h-3" />
                  <span>Copy Stamp</span>
                </>
              )}
            </button>
          </div>

          {/* Format Toggle */}
          <div className="flex items-center justify-between gap-2 text-xs">
            <span className="text-slate-400">Top Bar Display Format</span>
            <div className="inline-flex p-0.5 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px]">
              <button
                type="button"
                onClick={() => setDisplayMode('zulu')}
                className={`px-2 py-1 rounded-md transition-colors cursor-pointer ${
                  displayMode === 'zulu'
                    ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                HH:MM:SSZ
              </button>
              <button
                type="button"
                onClick={() => setDisplayMode('dtg')}
                className={`px-2 py-1 rounded-md transition-colors cursor-pointer ${
                  displayMode === 'dtg'
                    ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                NATO DTG
              </button>
            </div>
          </div>

          {/* Distributed Node Sync Reference */}
          <div className="pt-2.5 border-t border-slate-800 space-y-1.5">
            <div className="text-[11px] font-mono text-slate-400">
              Distributed Node Sync Drift (UTC Baseline)
            </div>
            <div className="space-y-1">
              {DISTRIBUTED_NODE_SYNC_BASELINE.map((row) => (
                <div
                  key={row.domain}
                  className="flex items-center justify-between gap-2 text-[11px] font-mono"
                >
                  <span className="text-slate-300 font-sans truncate">{row.domain}</span>
                  <span className="text-emerald-300 tabular-nums shrink-0">
                    {row.offsetNs} · {row.stratum}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {onOpenTimingWatch && (
            <button
              type="button"
              onClick={() => {
                setIsOpen(false);
                onOpenTimingWatch();
              }}
              className="w-full py-2 px-3 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 hover:border-cyan-500/40 text-xs font-mono text-cyan-300 flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
            >
              <Radio className="w-3.5 h-3.5" />
              <span>Open PTP Stratum-1 &amp; GNSS Holdover Watch</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
};
