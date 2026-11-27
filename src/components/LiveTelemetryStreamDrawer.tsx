import React, { useState } from 'react';
import { 
  Radio, 
  Pause, 
  Play, 
  Trash2, 
  Filter, 
  ChevronUp, 
  ChevronDown, 
  ExternalLink,
  ShieldAlert,
  Search,
  SlidersHorizontal
} from 'lucide-react';
import { TelemetryEvent, EventSeverity } from '../types/security';

interface LiveTelemetryStreamDrawerProps {
  events: TelemetryEvent[];
  isStreaming: boolean;
  onToggleStreaming: () => void;
  onClearEvents: () => void;
  speed: number;
  onChangeSpeed: (speed: number) => void;
}

export const LiveTelemetryStreamDrawer: React.FC<LiveTelemetryStreamDrawerProps> = ({
  events,
  isStreaming,
  onToggleStreaming,
  onClearEvents,
  speed,
  onChangeSpeed,
}) => {
  const [isExpanded, setIsExpanded] = useState(false);
  const [selectedPlatform, setSelectedPlatform] = useState<string>('all');
  const [selectedSeverity, setSelectedSeverity] = useState<string>('all');
  const [selectedEvent, setSelectedEvent] = useState<TelemetryEvent | null>(null);

  const filteredEvents = events.filter((e) => {
    const matchesPlatform = selectedPlatform === 'all' || e.platform === selectedPlatform;
    const matchesSeverity = selectedSeverity === 'all' || e.severity === selectedSeverity;
    return matchesPlatform && matchesSeverity;
  });

  return (
    <div className="bg-slate-900 border-t border-slate-800 text-slate-100 select-none">
      {/* Drawer Control Bar */}
      <div className="px-6 py-2.5 flex items-center justify-between gap-4 bg-slate-950/90 border-b border-slate-800/80">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => setIsExpanded(!isExpanded)}
            className="flex items-center gap-2 text-xs font-semibold text-slate-200 hover:text-cyan-400 transition-colors"
          >
            <Radio className={`w-3.5 h-3.5 ${isStreaming ? 'text-cyan-400 animate-pulse' : 'text-slate-500'}`} />
            <span>Real-Time Kernel & Flow Stream</span>
            <span className="font-mono text-[11px] text-slate-400 tabular-nums">
              ({filteredEvents.length} events buffered)
            </span>
            {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronUp className="w-3.5 h-3.5" />}
          </button>

          <div className="hidden sm:flex items-center gap-1.5 pl-3 border-l border-slate-800 text-xs">
            <button
              type="button"
              onClick={onToggleStreaming}
              className={`px-2 py-0.5 rounded text-[11px] font-medium flex items-center gap-1 ${
                isStreaming
                  ? 'bg-amber-950 text-amber-300 border border-amber-800'
                  : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
              }`}
            >
              {isStreaming ? <Pause className="w-3 h-3" /> : <Play className="w-3 h-3" />}
              {isStreaming ? 'Pause Stream' : 'Resume'}
            </button>

            <button
              type="button"
              onClick={onClearEvents}
              className="px-2 py-0.5 rounded text-[11px] font-medium text-slate-400 hover:text-slate-200 bg-slate-800 border border-slate-700"
              title="Clear event buffer"
            >
              <Trash2 className="w-3 h-3" />
            </button>
          </div>
        </div>

        {/* Speed and Filter pills */}
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1 bg-slate-900 border border-slate-800 rounded-lg p-0.5 text-[11px] font-mono">
            {[1, 2, 5].map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => onChangeSpeed(s)}
                className={`px-2 py-0.5 rounded ${
                  speed === s ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {s}x
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setIsExpanded(!isExpanded)}
            className="text-xs text-cyan-400 hover:text-cyan-300 font-mono"
          >
            {isExpanded ? 'Collapse' : 'Expand Inspector'}
          </button>
        </div>
      </div>

      {/* Expanded Table & Inspector */}
      {isExpanded && (
        <div className="p-4 space-y-3 bg-slate-950 max-h-96 flex flex-col">
          {/* Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs pb-2 border-b border-slate-800">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-slate-400 font-medium">Platform:</span>
              {['all', 'OpenBSD', 'FreeBSD', 'Linux', 'PaloAlto', 'Fortinet', 'EDR'].map((plat) => (
                <button
                  key={plat}
                  type="button"
                  onClick={() => setSelectedPlatform(plat)}
                  className={`px-2 py-0.5 rounded text-[11px] font-mono ${
                    selectedPlatform === plat
                      ? 'bg-slate-800 text-cyan-400 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {plat}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2">
              <span className="text-slate-400 font-medium">Severity:</span>
              {['all', 'critical', 'high', 'medium', 'info'].map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSelectedSeverity(sev)}
                  className={`px-2 py-0.5 rounded text-[11px] font-mono uppercase ${
                    selectedSeverity === sev
                      ? 'bg-slate-800 text-cyan-400 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
          </div>

          {/* Events Stream Table */}
          <div className="overflow-y-auto flex-1 font-mono text-xs">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="text-slate-500 border-b border-slate-900 text-[11px]">
                  <th className="py-1.5 px-2">Timestamp</th>
                  <th className="py-1.5 px-2">Platform</th>
                  <th className="py-1.5 px-2">Device</th>
                  <th className="py-1.5 px-2">Severity</th>
                  <th className="py-1.5 px-2">Flow (Src ➔ Dst)</th>
                  <th className="py-1.5 px-2">Action</th>
                  <th className="py-1.5 px-2">Message / MITRE</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-900/60">
                {filteredEvents.slice(0, 30).map((evt) => (
                  <tr
                    key={evt.id}
                    onClick={() => setSelectedEvent(evt)}
                    className="hover:bg-slate-900 cursor-pointer transition-colors"
                  >
                    <td className="py-1 px-2 text-slate-400 whitespace-nowrap">{evt.timestamp}</td>
                    <td className="py-1 px-2 text-cyan-400 font-semibold">{evt.platform}</td>
                    <td className="py-1 px-2 text-slate-300">{evt.device}</td>
                    <td className="py-1 px-2">
                      <span className={`px-1.5 py-0.2 rounded text-[10px] uppercase ${
                        evt.severity === 'critical'
                          ? 'bg-red-950 text-red-300'
                          : evt.severity === 'high'
                            ? 'bg-amber-950 text-amber-300'
                            : evt.severity === 'medium'
                              ? 'bg-slate-800 text-slate-300'
                              : 'text-slate-500'
                      }`}>
                        {evt.severity}
                      </span>
                    </td>
                    <td className="py-1 px-2 text-slate-300 whitespace-nowrap">
                      {evt.srcIp}:{evt.srcPort} ➔ {evt.dstIp}:{evt.dstPort} ({evt.proto})
                    </td>
                    <td className="py-1 px-2">
                      <span className={`font-bold ${
                        evt.action === 'BLOCK' ? 'text-red-400' : evt.action === 'ALERT' ? 'text-amber-400' : 'text-emerald-400'
                      }`}>
                        {evt.action}
                      </span>
                    </td>
                    <td className="py-1 px-2 text-slate-300 truncate max-w-xs sm:max-w-md">
                      {evt.message}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Event Inspector Modal if clicked */}
          {selectedEvent && (
            <div className="p-3 bg-slate-900 border border-slate-800 rounded-lg space-y-2 text-xs font-mono">
              <div className="flex items-center justify-between pb-1 border-b border-slate-800">
                <span className="font-bold text-slate-100">
                  Packet & Event Detail: {selectedEvent.id}
                </span>
                <button
                  type="button"
                  onClick={() => setSelectedEvent(null)}
                  className="text-slate-400 hover:text-slate-200"
                >
                  Close
                </button>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] text-slate-300">
                <div>Device: <span className="text-cyan-400">{selectedEvent.device}</span></div>
                <div>Protocol: <span className="text-cyan-400">{selectedEvent.proto}</span></div>
                <div>Action: <span className="text-red-400 font-bold">{selectedEvent.action}</span></div>
                <div>Delta Anomaly: <span className="text-amber-400">{selectedEvent.anomalyDelta ? `+${selectedEvent.anomalyDelta}σ` : 'Nominal'}</span></div>
              </div>
              <div className="p-2 bg-slate-950 rounded text-slate-300 leading-relaxed text-[11px]">
                {selectedEvent.message}
              </div>
              {selectedEvent.mitreTechnique && (
                <div className="text-[11px] text-amber-300">
                  MITRE ATT&CK: {selectedEvent.mitreTechnique} ({selectedEvent.mitreTactic})
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
