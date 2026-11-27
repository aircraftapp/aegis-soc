import React, { useState, useMemo } from 'react';
import { 
  Clock, 
  AlertTriangle, 
  ShieldAlert, 
  ShieldCheck, 
  Activity, 
  Flame, 
  Zap, 
  Filter, 
  Search, 
  ChevronDown, 
  ChevronUp, 
  ArrowRight, 
  Server, 
  Cpu, 
  Radio, 
  CheckCircle2, 
  Copy, 
  Check, 
  ExternalLink,
  Layers,
  Sparkles
} from 'lucide-react';
import { TelemetryEvent, IncidentAnalysisResult, EventSeverity } from '../types/security';

interface IncidentTimelineProps {
  telemetryEvents: TelemetryEvent[];
  latestAnalysis?: IncidentAnalysisResult | null;
  onSelectEvent?: (event: TelemetryEvent) => void;
  onQuarantineIp?: (ip: string) => void;
  maxEvents?: number;
}

export const IncidentTimeline: React.FC<IncidentTimelineProps> = ({
  telemetryEvents,
  latestAnalysis,
  onSelectEvent,
  onQuarantineIp,
  maxEvents = 30,
}) => {
  const [filterMode, setFilterMode] = useState<'all' | 'anomalies_only' | 'high_critical'>('all');
  const [platformFilter, setPlatformFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Parse and sort events chronologically
  const sortedEvents = useMemo(() => {
    let list = [...telemetryEvents];

    // Filter by mode
    if (filterMode === 'anomalies_only') {
      list = list.filter(e => (e.anomalyDelta && e.anomalyDelta >= 2.0) || e.severity === 'critical');
    } else if (filterMode === 'high_critical') {
      list = list.filter(e => e.severity === 'critical' || e.severity === 'high');
    }

    // Filter by platform
    if (platformFilter !== 'all') {
      list = list.filter(e => e.platform.toLowerCase() === platformFilter.toLowerCase());
    }

    // Filter by search query
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      list = list.filter(e => 
        e.message.toLowerCase().includes(q) ||
        e.device.toLowerCase().includes(q) ||
        e.srcIp.toLowerCase().includes(q) ||
        (e.mitreTechnique && e.mitreTechnique.toLowerCase().includes(q))
      );
    }

    return list.slice(0, maxEvents);
  }, [telemetryEvents, filterMode, platformFilter, searchQuery, maxEvents]);

  // Statistics
  const timelineStats = useMemo(() => {
    const total = sortedEvents.length;
    const anomaliesCount = sortedEvents.filter(e => (e.anomalyDelta && e.anomalyDelta >= 2.0) || e.severity === 'critical').length;
    const blockedCount = sortedEvents.filter(e => e.action === 'BLOCK' || e.action === 'QUARANTINE').length;
    return { total, anomaliesCount, blockedCount };
  }, [sortedEvents]);

  const toggleExpand = (id: string) => {
    setExpandedEventId(prev => prev === id ? null : id);
  };

  const handleCopyIp = (ip: string, id: string) => {
    navigator.clipboard.writeText(ip);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  // Node helper
  const getNodeIndicator = (evt: TelemetryEvent) => {
    const isHighAnomaly = (evt.anomalyDelta && evt.anomalyDelta >= 3.0) || evt.severity === 'critical';
    const isMediumAnomaly = (evt.anomalyDelta && evt.anomalyDelta >= 1.5) || evt.severity === 'high';

    if (isHighAnomaly) {
      return {
        outerGlow: 'bg-red-500/20 ring-4 ring-red-500/40 animate-pulse',
        nodeBg: 'bg-red-500 text-white shadow-[0_0_12px_#ef4444]',
        icon: <Flame className="w-3.5 h-3.5" />,
        badge: 'AI CRITICAL ANOMALY',
        badgeClass: 'bg-red-950 text-red-300 border-red-800',
      };
    }
    if (isMediumAnomaly) {
      return {
        outerGlow: 'bg-amber-500/20 ring-2 ring-amber-500/30',
        nodeBg: 'bg-amber-500 text-slate-950',
        icon: <AlertTriangle className="w-3.5 h-3.5" />,
        badge: 'ELEVATED DEVIATION',
        badgeClass: 'bg-amber-950 text-amber-300 border-amber-800',
      };
    }
    if (evt.action === 'BLOCK') {
      return {
        outerGlow: 'bg-sky-500/20',
        nodeBg: 'bg-sky-500 text-slate-950',
        icon: <ShieldAlert className="w-3.5 h-3.5" />,
        badge: 'FIREWALL DROP',
        badgeClass: 'bg-sky-950 text-sky-300 border-sky-800',
      };
    }
    return {
      outerGlow: 'bg-slate-800',
      nodeBg: 'bg-slate-700 text-slate-300',
      icon: <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />,
      badge: 'STATEFUL PASS',
      badgeClass: 'bg-slate-900 text-slate-400 border-slate-800',
    };
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden flex flex-col font-sans">
      {/* Timeline Header & Filters */}
      <div className="p-4 sm:p-5 border-b border-slate-800 bg-slate-950/80 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-cyan-950/80 border border-cyan-800 text-cyan-400">
              <Clock className="w-5 h-5 animate-pulse" />
            </span>
            <div>
              <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
                <span>Chronological Incident Timeline</span>
                <span className="text-[11px] font-mono font-semibold px-2 py-0.5 rounded bg-red-950 text-red-300 border border-red-800 uppercase">
                  AI Flagged
                </span>
              </h2>
              <p className="text-xs text-slate-400">
                Sequential telemetry chain of events linked via continuous vertical timeline spine with highlighted kernel anomaly spikes.
              </p>
            </div>
          </div>
        </div>

        {/* Filter Controls */}
        <div className="flex flex-wrap items-center gap-2.5 font-mono text-xs">
          {/* Severity Mode Pill Switcher */}
          <div className="inline-flex rounded-lg p-0.5 bg-slate-950 border border-slate-800 text-[11px]">
            <button
              type="button"
              onClick={() => setFilterMode('all')}
              className={`px-2.5 py-1 rounded transition-colors ${filterMode === 'all' ? 'bg-slate-800 text-cyan-300 font-bold' : 'text-slate-400 hover:text-slate-200'}`}
            >
              All Events ({telemetryEvents.length})
            </button>
            <button
              type="button"
              onClick={() => setFilterMode('anomalies_only')}
              className={`px-2.5 py-1 rounded transition-colors flex items-center gap-1 ${filterMode === 'anomalies_only' ? 'bg-red-950 text-red-300 border border-red-800 font-bold' : 'text-slate-400 hover:text-slate-200'}`}
            >
              <Flame className="w-3 h-3 text-red-400" />
              <span>AI Anomalies</span>
            </button>
            <button
              type="button"
              onClick={() => setFilterMode('high_critical')}
              className={`px-2.5 py-1 rounded transition-colors ${filterMode === 'high_critical' ? 'bg-amber-950 text-amber-300 border border-amber-800 font-bold' : 'text-slate-400 hover:text-slate-200'}`}
            >
              High & Critical
            </button>
          </div>

          {/* Platform Filter */}
          <select
            value={platformFilter}
            onChange={(e) => setPlatformFilter(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-slate-200 focus:outline-none focus:border-cyan-500 text-xs"
          >
            <option value="all">All Enclaves</option>
            <option value="openbsd">OpenBSD PF</option>
            <option value="freebsd">FreeBSD IPFW</option>
            <option value="linux">Linux eBPF</option>
            <option value="paloalto">Palo Alto</option>
            <option value="edr">EDR / XDR</option>
          </select>

          {/* Search Box */}
          <div className="relative">
            <input
              type="text"
              placeholder="Search IP or technique..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-48 bg-slate-950 border border-slate-800 rounded-lg pl-7 pr-2.5 py-1 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
            />
            <Search className="w-3 h-3 text-slate-500 absolute left-2 top-2" />
          </div>
        </div>
      </div>

      {/* Ribbon Stats Strip */}
      <div className="px-5 py-2.5 bg-slate-950 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
        <div className="flex items-center gap-4">
          <span className="text-slate-400">Timeline Length: <strong className="text-slate-100">{timelineStats.total} Events</strong></span>
          <span className="text-slate-400">Anomalous Deviations: <strong className="text-red-400">{timelineStats.anomaliesCount} Flagged</strong></span>
          <span className="text-slate-400">Enforcement Drops: <strong className="text-emerald-400">{timelineStats.blockedCount} Blocked</strong></span>
        </div>

        <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
          <Activity className="w-3.5 h-3.5 text-cyan-400 animate-pulse" />
          <span>Real-Time Chronological Stream Active</span>
        </div>
      </div>

      {/* Main Vertical Timeline Container */}
      <div className="p-5 sm:p-6 relative max-h-[600px] overflow-y-auto">
        {sortedEvents.length === 0 ? (
          <div className="p-10 text-center text-xs font-mono text-slate-500 bg-slate-950/60 rounded-xl border border-slate-800">
            No events match the selected timeline filters.
          </div>
        ) : (
          <div className="relative pl-6 sm:pl-8 space-y-6">
            {/* The Vertical Continuous Connector Spine Line */}
            <div 
              className="absolute left-2.5 sm:left-3.5 top-3 bottom-3 w-0.5 bg-gradient-to-b from-cyan-500 via-red-500 to-emerald-500/60" 
              aria-hidden="true" 
            />

            {sortedEvents.map((evt, idx) => {
              const nodeInfo = getNodeIndicator(evt);
              const isExpanded = expandedEventId === evt.id;
              const isHighSpike = (evt.anomalyDelta && evt.anomalyDelta >= 3.0) || evt.severity === 'critical';

              return (
                <div key={evt.id} className="relative group">
                  {/* Spine Node Icon / Anchor */}
                  <div 
                    className={`absolute -left-6 sm:-left-8 top-1.5 w-6 h-6 sm:w-7 sm:h-7 rounded-full flex items-center justify-center text-xs transition-transform group-hover:scale-110 z-10 ${nodeInfo.outerGlow} ${nodeInfo.nodeBg}`}
                    title={nodeInfo.badge}
                  >
                    {nodeInfo.icon}
                  </div>

                  {/* Timeline Event Card */}
                  <div className={`p-4 rounded-xl border transition-all ${
                    isHighSpike
                      ? 'bg-red-950/20 border-red-800/80 shadow-[0_0_15px_rgba(239,68,68,0.15)] hover:border-red-600'
                      : evt.severity === 'high'
                      ? 'bg-amber-950/20 border-amber-800/80 hover:border-amber-600'
                      : 'bg-slate-950/80 hover:bg-slate-850 border-slate-800/90'
                  }`}>
                    {/* Event Header Row */}
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                        <span className="text-slate-400 font-semibold">{evt.timestamp}</span>
                        <span className="text-slate-600">·</span>
                        <span className="text-cyan-400 font-bold">{evt.device}</span>
                        <span className="px-1.5 py-0.2 rounded text-[10px] font-bold bg-slate-900 text-slate-300 border border-slate-800">
                          {evt.platform}
                        </span>

                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold border uppercase ${nodeInfo.badgeClass}`}>
                          {evt.action}
                        </span>

                        {evt.anomalyDelta && evt.anomalyDelta > 0 && (
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold font-mono border flex items-center gap-1 ${
                            evt.anomalyDelta >= 3.0
                              ? 'bg-red-950 text-red-300 border-red-800 animate-pulse'
                              : evt.anomalyDelta >= 1.5
                              ? 'bg-amber-950 text-amber-300 border-amber-800'
                              : 'bg-slate-900 text-cyan-300 border-slate-800'
                          }`}>
                            <Zap className="w-3 h-3 text-red-400" />
                            <span>+{evt.anomalyDelta.toFixed(2)}σ Anomaly</span>
                          </span>
                        )}
                      </div>

                      {/* Expand / Collapse Button */}
                      <button
                        type="button"
                        onClick={() => toggleExpand(evt.id)}
                        className="text-xs font-mono text-slate-400 hover:text-cyan-400 flex items-center gap-1 self-start sm:self-auto"
                      >
                        <span>{isExpanded ? 'Hide Trace' : 'Inspect Flow'}</span>
                        {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      </button>
                    </div>

                    {/* Event Core Summary Message */}
                    <div className="mt-2 text-xs sm:text-sm text-slate-200 leading-relaxed font-sans">
                      {evt.message}
                    </div>

                    {/* MITRE Technique & Network Flow Metadata */}
                    <div className="mt-2.5 pt-2 border-t border-slate-850 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                      <div className="flex flex-wrap items-center gap-3 text-slate-400 text-[11px]">
                        <span>Proto: <strong className="text-slate-200">{evt.proto}</strong></span>
                        <span>Source: <strong className="text-amber-300">{evt.srcIp}:{evt.srcPort}</strong></span>
                        <span>➔</span>
                        <span>Dest: <strong className="text-slate-200">{evt.dstIp}:{evt.dstPort}</strong></span>
                      </div>

                      {evt.mitreTechnique && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-purple-950/80 text-purple-300 border border-purple-800 font-semibold">
                          MITRE: {evt.mitreTechnique}
                        </span>
                      )}
                    </div>

                    {/* Deep-Dive Trace Drawer (When Expanded) */}
                    {isExpanded && (
                      <div className="mt-3 pt-3 border-t border-slate-800 space-y-3 font-mono text-xs animate-fadeIn">
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 bg-slate-900/80 p-3 rounded-lg border border-slate-800 text-[11px]">
                          <div>
                            <span className="text-slate-500 block">Packet Identifier:</span>
                            <span className="text-slate-300 font-semibold">{evt.id}</span>
                          </div>
                          <div>
                            <span className="text-slate-500 block">Kernel Enforcement Engine:</span>
                            <span className="text-cyan-300 font-semibold">
                              {evt.platform === 'OpenBSD' ? 'pf(4) Packet Filter / pflog0' :
                               evt.platform === 'FreeBSD' ? 'ipfw / dummynet shaping pipe' :
                               evt.platform === 'Linux' ? 'eBPF XDP hook & nftables' :
                               evt.platform === 'PaloAlto' ? 'PAN-OS App-ID Layer-7' : 'EDR Tracepoint'}
                            </span>
                          </div>
                          <div>
                            <span className="text-slate-500 block">Anomaly Deviation Z-Score:</span>
                            <span className={evt.anomalyDelta && evt.anomalyDelta >= 3.0 ? 'text-red-400 font-bold' : 'text-slate-300'}>
                              {evt.anomalyDelta ? `+${evt.anomalyDelta.toFixed(2)}σ` : 'Nominal Baseline'}
                            </span>
                          </div>
                          <div>
                            <span className="text-slate-500 block">Severity Level:</span>
                            <span className="uppercase text-amber-300 font-bold">{evt.severity}</span>
                          </div>
                        </div>

                        {/* Interactive Remediate / Quarantine Action */}
                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                          <button
                            type="button"
                            onClick={() => handleCopyIp(evt.srcIp, evt.id)}
                            className="px-2.5 py-1 text-[11px] rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 flex items-center gap-1.5 transition-colors"
                          >
                            {copiedId === evt.id ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3 text-slate-400" />}
                            <span>{copiedId === evt.id ? 'IP Copied' : `Copy ${evt.srcIp}`}</span>
                          </button>

                          {onQuarantineIp && evt.action !== 'BLOCK' && (
                            <button
                              type="button"
                              onClick={() => onQuarantineIp(evt.srcIp)}
                              className="px-3 py-1 text-[11px] font-bold rounded bg-red-950 hover:bg-red-900 text-red-300 border border-red-800 transition-colors flex items-center gap-1.5 shadow-sm"
                            >
                              <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
                              <span>Quarantine {evt.srcIp} via SOAR</span>
                            </button>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Footer Info */}
      <div className="p-3 bg-slate-950 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
        <div className="flex items-center gap-2">
          <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
          <span>AI Engine Correlating Continuous Telemetry against Baseline Gaussian Model</span>
        </div>
        <div className="flex items-center gap-3">
          <span className="text-red-400 font-semibold">● Red Node: High Anomaly</span>
          <span className="text-amber-400 font-semibold">● Amber: Warning</span>
          <span className="text-emerald-400 font-semibold">● Green: Nominal Pass</span>
        </div>
      </div>
    </div>
  );
};
