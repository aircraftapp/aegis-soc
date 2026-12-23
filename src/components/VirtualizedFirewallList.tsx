import React, { useRef, useState, useCallback, useEffect } from 'react';
import { RefreshCw, AlertTriangle, CheckCircle2, Lock, Building2 } from 'lucide-react';
import { HyperscaleFirewallRecord } from '../utils/hyperscaleFirewallFleet';
import { RuleSyncStatus } from './FirewallRuleUsageChart';
import { ZoneMicrosegSummary } from './FirewallZoneMicrosegPanel';

interface VirtualizedFirewallListProps {
  items: HyperscaleFirewallRecord[];
  selectedFwId: string;
  onSelectFw: (fw: HyperscaleFirewallRecord) => void;
  getSyncMeta: (fw: HyperscaleFirewallRecord) => {
    state: RuleSyncStatus;
    lastSyncedAt: string;
    latencyMs: number;
  };
  onSyncNode: (fwId: string) => void;
  nodeMicrosegSummaries: Record<string, ZoneMicrosegSummary>;
  isHyperscaleMode: boolean;
}

const ITEM_HEIGHT = 148;
const ITEM_GAP = 10;
const STRIDE = ITEM_HEIGHT + ITEM_GAP;
const VIEWPORT_HEIGHT = 700;
const OVERSCAN = 3;

export const VirtualizedFirewallList: React.FC<VirtualizedFirewallListProps> = ({
  items,
  selectedFwId,
  onSelectFw,
  getSyncMeta,
  onSyncNode,
  nodeMicrosegSummaries,
  isHyperscaleMode,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);

  // Reset scroll position smoothly when the filtered list shrinks below current scroll offset
  useEffect(() => {
    const maxScroll = Math.max(0, items.length * STRIDE - VIEWPORT_HEIGHT);
    if (scrollTop > maxScroll && containerRef.current) {
      containerRef.current.scrollTop = 0;
      setScrollTop(0);
    }
  }, [items.length, scrollTop]);

  const handleScroll = useCallback((e: React.UIEvent<HTMLDivElement>) => {
    setScrollTop(e.currentTarget.scrollTop);
  }, []);

  const totalHeight = items.length * STRIDE;
  const startIndex = Math.max(0, Math.floor(scrollTop / STRIDE) - OVERSCAN);
  const visibleCount = Math.ceil(VIEWPORT_HEIGHT / STRIDE) + OVERSCAN * 2;
  const endIndex = Math.min(items.length - 1, startIndex + visibleCount);

  const visibleSlice = items.slice(startIndex, endIndex + 1);
  const firstVisibleDisplay =
    items.length === 0 ? 0 : Math.min(items.length, Math.floor(scrollTop / STRIDE) + 1);
  const lastVisibleDisplay = Math.min(
    items.length,
    firstVisibleDisplay + Math.ceil(VIEWPORT_HEIGHT / STRIDE) - 1
  );

  return (
    <div className="space-y-2">
      {/* Windowed Viewport Readout */}
      <div className="flex items-center justify-between px-1 text-[11px] font-mono text-slate-400 tabular-nums">
        <span>
          Viewing{' '}
          <strong className="text-slate-200">
            {firstVisibleDisplay.toLocaleString()}–{lastVisibleDisplay.toLocaleString()}
          </strong>{' '}
          of <strong className="text-cyan-300">{items.length.toLocaleString()}</strong> firewalls
        </span>
        {isHyperscaleMode && (
          <span className="text-emerald-300">
            60 FPS Virtualized ({visibleSlice.length} DOM nodes)
          </span>
        )}
      </div>

      {/* Virtual Scroll Container */}
      <div
        ref={containerRef}
        onScroll={handleScroll}
        style={{ height: `${Math.min(VIEWPORT_HEIGHT, Math.max(220, totalHeight + 8))}px` }}
        className="overflow-y-auto pr-1 rounded-xl border border-slate-800/80 bg-slate-950/35 p-1.5"
      >
        <div
          style={{
            height: `${totalHeight}px`,
            position: 'relative',
            width: '100%',
          }}
        >
          {visibleSlice.map((fw, offsetIdx) => {
            const absoluteIdx = startIndex + offsetIdx;
            const isSelected = fw.id === selectedFwId;
            const syncMeta = getSyncMeta(fw);
            const microsegMeta = nodeMicrosegSummaries[fw.id];

            const policyStateClass =
              fw.status === 'enforcing'
                ? 'fw-policy-status-enforcing bg-emerald-950/75 text-emerald-200 border-emerald-600/70'
                : fw.status === 'monitoring'
                  ? 'fw-policy-status-monitoring bg-sky-950/75 text-sky-200 border-sky-600/70'
                  : 'fw-policy-status-drift bg-amber-950/75 text-amber-200 border-amber-600/70';

            return (
              <div
                key={fw.id}
                onClick={() => onSelectFw(fw)}
                style={{
                  position: 'absolute',
                  top: 0,
                  left: 0,
                  right: 0,
                  height: `${ITEM_HEIGHT}px`,
                  transform: `translate3d(0, ${absoluteIdx * STRIDE}px, 0)`,
                }}
                className={`fw-fleet-card p-3.5 rounded-xl border cursor-pointer flex flex-col justify-between ${
                  isSelected
                    ? 'bg-slate-850 border-cyan-500/80 shadow-md shadow-cyan-950/25'
                    : 'bg-slate-900/90 border-slate-800 hover:bg-slate-900'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="font-bold text-xs sm:text-sm text-slate-100 truncate max-w-[175px]">
                        {fw.name}
                      </span>
                      <span
                        key={`${fw.id}-policy-${fw.status}`}
                        className={`fw-policy-status-indicator inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[9.5px] font-mono font-bold uppercase whitespace-nowrap shrink-0 ${policyStateClass}`}
                        title={`Active policy state: ${fw.status}`}
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full fw-policy-status-dot ${
                            fw.status === 'enforcing'
                              ? 'bg-emerald-400'
                              : fw.status === 'monitoring'
                                ? 'bg-sky-400'
                                : 'bg-amber-400'
                          }`}
                        />
                        <span>{fw.status}</span>
                      </span>
                      <button
                        key={`${fw.id}-badge-${syncMeta.state}`}
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSyncNode(fw.id);
                        }}
                        title={`Rule Sync: ${syncMeta.state.toUpperCase()} (${syncMeta.lastSyncedAt}) — click to re-sync`}
                        className={`fw-sync-badge fw-policy-status-indicator inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[9.5px] font-mono font-semibold whitespace-nowrap shrink-0 cursor-pointer ${
                          syncMeta.state === 'syncing'
                            ? 'fw-sync-badge-syncing bg-cyan-950/70 text-cyan-300 border-cyan-700'
                            : syncMeta.state === 'drift'
                              ? 'fw-sync-badge-drift fw-policy-status-drift bg-amber-950/60 text-amber-300 border-amber-700'
                              : 'fw-sync-badge-synced bg-emerald-950/60 text-emerald-300 border-emerald-800'
                        }`}
                      >
                        {syncMeta.state === 'syncing' ? (
                          <RefreshCw className="w-2.5 h-2.5 animate-spin" />
                        ) : syncMeta.state === 'drift' ? (
                          <AlertTriangle className="w-2.5 h-2.5" />
                        ) : (
                          <CheckCircle2 className="w-2.5 h-2.5" />
                        )}
                        <span>
                          {syncMeta.state === 'syncing'
                            ? 'Syncing…'
                            : syncMeta.state === 'drift'
                              ? 'Drift'
                              : 'Synced'}
                        </span>
                      </button>
                    </div>

                    {/* Multi-Tenant Ownership + VRF/VNI Isolation Readout */}
                    <div className="text-[10.5px] font-mono text-slate-300 flex items-center gap-1.5 truncate">
                      <Building2 className="w-3 h-3 text-purple-400 shrink-0" />
                      <span className="text-purple-200 font-semibold">{fw.tenantShortCode}</span>
                      <span className="text-slate-500">·</span>
                      <span className="text-cyan-300">{fw.vrfId}</span>
                      <span className="text-slate-500">·</span>
                      <span className="text-slate-400 tabular-nums">VNI {fw.vni}</span>
                    </div>

                    <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5 truncate">
                      <span className="tabular-nums">{fw.ip}</span>
                      <span>·</span>
                      <span className="text-sky-300 font-semibold">{fw.region}</span>
                      <span>·</span>
                      <span className="truncate">{fw.location}</span>
                    </div>
                  </div>

                  <div className="text-right shrink-0">
                    <span className="text-[10.5px] font-mono font-semibold text-cyan-300 block">
                      {fw.type.replace(/_/g, ' ').toUpperCase()}
                    </span>
                    <div className="text-[10px] font-mono text-slate-400 tabular-nums">
                      {fw.osVersion}
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-2 pt-2 border-t border-slate-800/80 text-xs font-mono">
                  <div>
                    <span className="text-[9.5px] text-slate-500 block">CPU LOAD</span>
                    <span className="font-semibold text-slate-200 tabular-nums">{fw.cpuUsage}%</span>
                  </div>
                  <div>
                    <span className="text-[9.5px] text-slate-500 block">BLOCKED PKTS</span>
                    <span className="font-semibold text-cyan-400 tabular-nums">
                      {fw.blockedToday.toLocaleString()}
                    </span>
                  </div>
                  <div>
                    <span className="text-[9.5px] text-slate-500 block">IT↔OT ZONE</span>
                    <span
                      key={`${fw.id}-zt-${microsegMeta?.isStrictLocked ? 'locked' : 'default'}`}
                      className={`fw-policy-status-indicator inline-flex items-center gap-1 font-semibold tabular-nums text-[11px] ${
                        microsegMeta
                          ? microsegMeta.isStrictLocked
                            ? 'text-cyan-300'
                            : 'text-amber-300'
                          : 'text-emerald-300'
                      }`}
                    >
                      <Lock className="w-3 h-3 shrink-0" />
                      <span className="truncate">
                        {microsegMeta
                          ? microsegMeta.isStrictLocked
                            ? `Locked (${microsegMeta.enforcingCount})`
                            : `Partial (${microsegMeta.enforcingCount}/${microsegMeta.totalCount})`
                          : 'L3.5 Guard'}
                      </span>
                    </span>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
