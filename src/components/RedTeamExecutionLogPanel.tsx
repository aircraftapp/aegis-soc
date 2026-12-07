import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Clock,
  Terminal,
  Download,
  Search,
  Play,
  Trash2,
  ChevronDown,
  ChevronUp,
  Layers,
} from 'lucide-react';

export type RedTeamPhaseVerdict = 'PENDING' | 'RUNNING' | 'BLOCKED' | 'DETECTED' | 'BYPASSED';

export interface RedTeamExecutionLogEntry {
  id: string;
  phaseOrder: number;
  timestampUtc: string;
  operationCode: string;
  adversaryGroup: string;
  tactic: string;
  tacticId: string;
  techniqueId: string;
  techniqueName: string;
  defenseLayer: string;
  commandPreview: string;
  verdict: RedTeamPhaseVerdict;
  mttdSeconds: number | null;
  telemetryNote: string;
  countermeasure: string;
}

export interface RedTeamMappedStep {
  id: string;
  order: number;
  tactic: string;
  techniqueId: string;
  techniqueName: string;
  defenseLayer: string;
  verdict: RedTeamPhaseVerdict;
  observedMttdSec: number | null;
}

interface RedTeamExecutionLogPanelProps {
  operationCode: string;
  adversaryGroup: string;
  isRunning: boolean;
  mappedSteps: RedTeamMappedStep[];
  entries: RedTeamExecutionLogEntry[];
  onLaunchSimulation: () => void;
  onClearEntries: () => void;
}

const MITRE_ATTACK_PHASES: Array<{ tacticId: string; tactic: string; shortLabel: string }> = [
  { tacticId: 'TA0001', tactic: 'Initial Access', shortLabel: 'Initial Access' },
  { tacticId: 'TA0002', tactic: 'Execution', shortLabel: 'Execution' },
  { tacticId: 'TA0005', tactic: 'Defense Evasion', shortLabel: 'Defense Evasion' },
  { tacticId: 'TA0006', tactic: 'Credential Access', shortLabel: 'Credential Access' },
  { tacticId: 'TA0007', tactic: 'Discovery', shortLabel: 'Discovery' },
  { tacticId: 'TA0008', tactic: 'Lateral Movement', shortLabel: 'Lateral Movement' },
  { tacticId: 'TA0011', tactic: 'Command & Control', shortLabel: 'C2 Channel' },
  { tacticId: 'TA0010', tactic: 'Exfiltration', shortLabel: 'Exfiltration' },
];

export function resolveMitreTacticId(tactic: string): string {
  const match = MITRE_ATTACK_PHASES.find(
    (p) => p.tactic.toLowerCase() === tactic.toLowerCase()
  );
  return match?.tacticId || 'TA0040';
}

export const RedTeamExecutionLogPanel: React.FC<RedTeamExecutionLogPanelProps> = ({
  operationCode,
  adversaryGroup,
  isRunning,
  mappedSteps,
  entries,
  onLaunchSimulation,
  onClearEntries,
}) => {
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | 'BLOCKED' | 'DETECTED' | 'BYPASSED'>('ALL');
  const [selectedTacticFilter, setSelectedTacticFilter] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [expandedEntryId, setExpandedEntryId] = useState<string | null>(null);

  // Real-time status per MITRE ATT&CK tactic cell derived directly from active mapped steps
  const attackMatrixRail = useMemo(() => {
    return MITRE_ATTACK_PHASES.map((phase) => {
      const stepsInPhase = mappedSteps.filter(
        (s) => s.tactic.toLowerCase() === phase.tactic.toLowerCase()
      );
      if (stepsInPhase.length === 0) {
        return { ...phase, state: 'OUT_OF_SCOPE' as const, steps: stepsInPhase };
      }
      if (stepsInPhase.some((s) => s.verdict === 'RUNNING')) {
        return { ...phase, state: 'RUNNING' as const, steps: stepsInPhase };
      }
      if (stepsInPhase.some((s) => s.verdict === 'BYPASSED')) {
        return { ...phase, state: 'FAIL' as const, steps: stepsInPhase };
      }
      if (stepsInPhase.some((s) => s.verdict === 'DETECTED')) {
        return { ...phase, state: 'ALERTED' as const, steps: stepsInPhase };
      }
      if (stepsInPhase.every((s) => s.verdict === 'BLOCKED')) {
        return { ...phase, state: 'PASS' as const, steps: stepsInPhase };
      }
      return { ...phase, state: 'QUEUED' as const, steps: stepsInPhase };
    });
  }, [mappedSteps]);

  const filteredEntries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return entries.filter((entry) => {
      if (verdictFilter !== 'ALL' && entry.verdict !== verdictFilter) return false;
      if (
        selectedTacticFilter &&
        entry.tactic.toLowerCase() !== selectedTacticFilter.toLowerCase()
      ) {
        return false;
      }
      if (q) {
        const hay = `${entry.tactic} ${entry.tacticId} ${entry.techniqueId} ${entry.techniqueName} ${entry.defenseLayer} ${entry.commandPreview} ${entry.telemetryNote}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [entries, verdictFilter, selectedTacticFilter, searchQuery]);

  const counts = useMemo(() => {
    const pass = entries.filter((e) => e.verdict === 'BLOCKED').length;
    const alerted = entries.filter((e) => e.verdict === 'DETECTED').length;
    const fail = entries.filter((e) => e.verdict === 'BYPASSED').length;
    return { total: entries.length, pass, alerted, fail };
  }, [entries]);

  const handleExportLogJson = () => {
    if (entries.length === 0) return;
    const payload = {
      exportedAtUtc: new Date().toISOString(),
      operationCode,
      adversaryGroup,
      summary: counts,
      mitreAttackPhaseMapping: attackMatrixRail.map((p) => ({
        tacticId: p.tacticId,
        tactic: p.tactic,
        phaseStatus: p.state,
        techniques: p.steps.map((s) => ({
          techniqueId: s.techniqueId,
          techniqueName: s.techniqueName,
          verdict: s.verdict,
          mttdSeconds: s.observedMttdSec,
        })),
      })),
      executionLog: entries,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `red-team-execution-log-${operationCode.toLowerCase()}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="Red Team Execution Log and MITRE ATT&CK Phase Mapping"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header & Actions */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-red-400 font-semibold flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5" />
              Red Team Execution Log
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-300">{operationCode}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              {counts.pass} Pass · {counts.alerted} Alerted · {counts.fail} Fail
            </span>
          </div>
          <h2 className="text-base font-semibold text-slate-100">
            Real-Time MITRE ATT&amp;CK Phase Mapping &amp; Emulation Transcript
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleExportLogJson}
            disabled={entries.length === 0}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 border border-slate-700 text-xs text-cyan-300 font-medium flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export Log (JSON)
          </button>
          <button
            type="button"
            onClick={onClearEntries}
            disabled={isRunning || entries.length === 0}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 border border-slate-700 text-xs text-slate-300 font-medium flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Clear Log
          </button>
        </div>
      </div>

      {/* Real-Time MITRE ATT&CK Phase Rail */}
      <div className="space-y-2">
        <div className="flex items-center justify-between text-xs text-slate-400">
          <span className="flex items-center gap-1.5 font-medium text-slate-300">
            <Layers className="w-3.5 h-3.5 text-cyan-400" />
            MITRE ATT&amp;CK Enterprise Kill-Chain Matrix (Click a tactic to filter log)
          </span>
          {selectedTacticFilter && (
            <button
              type="button"
              onClick={() => setSelectedTacticFilter(null)}
              className="text-cyan-400 hover:text-cyan-300 font-mono text-[11px] cursor-pointer"
            >
              Reset Tactic Filter ({selectedTacticFilter})
            </button>
          )}
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2">
          {attackMatrixRail.map((cell) => {
            const isSelected = selectedTacticFilter === cell.tactic;
            const statusConfig =
              cell.state === 'PASS'
                ? {
                    border: 'border-emerald-600/70 bg-emerald-950/35',
                    text: 'text-emerald-300',
                    label: 'PASS · Blocked',
                    Icon: CheckCircle2,
                  }
                : cell.state === 'FAIL'
                ? {
                    border: 'border-red-500/80 bg-red-950/40',
                    text: 'text-red-300',
                    label: 'FAIL · Bypassed',
                    Icon: XCircle,
                  }
                : cell.state === 'ALERTED'
                ? {
                    border: 'border-amber-500/70 bg-amber-950/35',
                    text: 'text-amber-300',
                    label: 'ALERT · Detected',
                    Icon: AlertTriangle,
                  }
                : cell.state === 'RUNNING'
                ? {
                    border: 'border-cyan-400 bg-cyan-950/45',
                    text: 'text-cyan-200',
                    label: 'EMULATING...',
                    Icon: Clock,
                  }
                : cell.state === 'QUEUED'
                ? {
                    border: 'border-slate-700 bg-slate-950/80',
                    text: 'text-slate-300',
                    label: 'Queued',
                    Icon: Clock,
                  }
                : {
                    border: 'border-slate-800/70 bg-slate-950/35 opacity-60',
                    text: 'text-slate-500',
                    label: 'Out of Scope',
                    Icon: Clock,
                  };

            const PhaseIcon = statusConfig.Icon;

            return (
              <button
                key={cell.tacticId}
                type="button"
                onClick={() =>
                  setSelectedTacticFilter((prev) => (prev === cell.tactic ? null : cell.tactic))
                }
                className={`text-left p-2.5 rounded-lg border transition-colors cursor-pointer ${
                  statusConfig.border
                } ${isSelected ? 'ring-2 ring-cyan-400/70' : ''}`}
              >
                <div className="flex items-center justify-between gap-1 font-mono text-[10px] text-slate-400">
                  <span>{cell.tacticId}</span>
                  <span>{cell.steps.length > 0 ? cell.steps[0].techniqueId : '—'}</span>
                </div>
                <div className="mt-1 text-xs font-semibold text-slate-100 truncate">
                  {cell.shortLabel}
                </div>
                <div className={`mt-1.5 flex items-center gap-1 font-mono text-[10px] font-semibold ${statusConfig.text}`}>
                  <PhaseIcon className="w-3 h-3 shrink-0" />
                  <span className="truncate">{statusConfig.label}</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1 border-t border-slate-800">
        <div className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs">
          {(
            [
              { id: 'ALL', label: `All (${counts.total})` },
              { id: 'BLOCKED', label: `Defense Pass (${counts.pass})` },
              { id: 'DETECTED', label: `Alerted (${counts.alerted})` },
              { id: 'BYPASSED', label: `Defense Fail (${counts.fail})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setVerdictFilter(tab.id)}
              className={`px-2.5 py-1 rounded-md font-mono text-[11px] transition-colors whitespace-nowrap cursor-pointer ${
                verdictFilter === tab.id
                  ? 'bg-slate-800 text-cyan-200 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-64">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter technique, tactic, command..."
            aria-label="Filter Red Team execution log"
            className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/60"
          />
        </div>
      </div>

      {/* Execution Log Table / Empty State */}
      {entries.length === 0 ? (
        <div className="p-8 rounded-lg bg-slate-950/60 border border-slate-800 text-center space-y-3">
          <p className="text-sm font-medium text-slate-200">
            No Red Team execution phases recorded in this session yet.
          </p>
          <p className="text-xs text-slate-400 max-w-lg mx-auto">
            Launch an adversary emulation above to stream live kill-chain phases mapped to MITRE ATT&amp;CK tactics with per-phase Defense Pass / Fail verdicts.
          </p>
          <button
            type="button"
            onClick={onLaunchSimulation}
            disabled={isRunning}
            className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-2 cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            Launch Adversary Emulation
          </button>
        </div>
      ) : (
        <div className="overflow-x-auto border border-slate-800 rounded-lg bg-slate-950/70">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 font-mono">
                <th className="py-2.5 px-3">Timestamp (UTC)</th>
                <th className="py-2.5 px-3">Phase</th>
                <th className="py-2.5 px-3">MITRE ATT&amp;CK Mapping</th>
                <th className="py-2.5 px-3">Defense Control</th>
                <th className="py-2.5 px-3">Phase Status</th>
                <th className="py-2.5 px-3 text-right">MTTD</th>
                <th className="py-2.5 px-3 text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredEntries.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-5 px-3 text-center text-slate-500 font-mono">
                    No execution log entries match your current filter.
                  </td>
                </tr>
              ) : (
                filteredEntries.map((entry) => {
                  const isExpanded = expandedEntryId === entry.id;
                  return (
                    <React.Fragment key={entry.id}>
                      <tr className="hover:bg-slate-900/70 transition-colors">
                        <td className="py-2.5 px-3 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                          {entry.timestampUtc.slice(11, 23)}
                        </td>
                        <td className="py-2.5 px-3 font-mono tabular-nums text-slate-300 whitespace-nowrap">
                          Phase 0{entry.phaseOrder}
                        </td>
                        <td className="py-2.5 px-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-cyan-300 font-semibold">
                              {entry.tacticId}
                            </span>
                            <span className="text-slate-400">{entry.tactic}</span>
                            <span aria-hidden="true" className="text-slate-600">
                              /
                            </span>
                            <span className="font-mono text-slate-100 font-semibold">
                              {entry.techniqueId}
                            </span>
                            <span className="text-slate-300">{entry.techniqueName}</span>
                          </div>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap">
                          {entry.defenseLayer}
                        </td>
                        <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                          {entry.verdict === 'BLOCKED' && (
                            <span className="text-emerald-400 font-semibold inline-flex items-center gap-1">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              DEFENSE PASS (Blocked)
                            </span>
                          )}
                          {entry.verdict === 'DETECTED' && (
                            <span className="text-amber-400 font-semibold inline-flex items-center gap-1">
                              <AlertTriangle className="w-3.5 h-3.5" />
                              ALERTED (Partial Pass)
                            </span>
                          )}
                          {entry.verdict === 'BYPASSED' && (
                            <span className="text-red-400 font-semibold inline-flex items-center gap-1">
                              <XCircle className="w-3.5 h-3.5" />
                              DEFENSE FAIL (Bypassed)
                            </span>
                          )}
                          {entry.verdict === 'RUNNING' && (
                            <span className="text-cyan-300 font-semibold inline-flex items-center gap-1">
                              <Clock className="w-3.5 h-3.5" />
                              EXECUTING PHASE...
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-200 whitespace-nowrap">
                          {entry.mttdSeconds !== null ? `${entry.mttdSeconds}s` : '—'}
                        </td>
                        <td className="py-2.5 px-3 text-right">
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedEntryId((prev) => (prev === entry.id ? null : entry.id))
                            }
                            className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 font-mono text-[11px] cursor-pointer"
                          >
                            {isExpanded ? 'Hide' : 'Inspect'}
                            {isExpanded ? (
                              <ChevronUp className="w-3.5 h-3.5" />
                            ) : (
                              <ChevronDown className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className="bg-slate-900/50">
                          <td colSpan={7} className="px-4 py-3 space-y-2 text-xs">
                            <div className="font-mono text-[11px] text-slate-300 bg-slate-950 border border-slate-800 rounded px-3 py-2 overflow-x-auto">
                              $ {entry.commandPreview}
                            </div>
                            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-slate-300">
                              <span>
                                <strong className="text-slate-200">Telemetry:</strong>{' '}
                                {entry.telemetryNote}
                              </span>
                              <span className="text-cyan-300">
                                <strong>Countermeasure:</strong> {entry.countermeasure}
                              </span>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
};
