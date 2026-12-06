import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Loader2,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
  Zap,
} from 'lucide-react';
import {
  EdrSensor,
  FirewallNode,
  IncidentAnalysisResult,
  SoarPlaybook,
} from '../types/security';

export interface SoarImpactedService {
  serviceName: string;
  tier: string;
  degradationPct: number;
  severity: 'LOW' | 'MODERATE' | 'HIGH';
  impactMechanism: string;
  failoverPath: string;
}

export interface SoarStepBlastRadius {
  stepNumber: number;
  targetPlatform: string;
  actionName: string;
  throughputImpactPct: number;
  reversible: boolean;
  riskNote: string;
}

export interface SoarImpactForecastResult {
  forecastId: string;
  model: string;
  playbookId: string;
  executionScope: string;
  generatedAtUtc: string;
  riskTier: 'LOW' | 'MODERATE' | 'ELEVATED' | 'CRITICAL';
  confidencePct: number;
  predictedThroughputDeltaPct: number;
  predictedLatencySpikeMs: number;
  estimatedRecoveryWindowSec: number;
  affectedSessionsEstimate: number;
  rollbackReadinessScore: number;
  executiveVerdict: string;
  impactedServices: SoarImpactedService[];
  stepBlastRadius: SoarStepBlastRadius[];
  preExecutionSafeguards: string[];
}

interface AutonomousSoarImpactForecastModalProps {
  isOpen: boolean;
  onClose: () => void;
  playbook: SoarPlaybook;
  executionScope: 'FULL_PLAYBOOK' | 'SINGLE_STEP';
  targetStepNumber?: number;
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  latestAnalysis?: IncidentAnalysisResult | null;
  isAutonomousMode: boolean;
  isExecutingPlaybook: boolean;
  onConfirmExecute: () => void;
}

export const AutonomousSoarImpactForecastModal: React.FC<
  AutonomousSoarImpactForecastModalProps
> = ({
  isOpen,
  onClose,
  playbook,
  executionScope,
  targetStepNumber,
  firewalls,
  edrSensors,
  latestAnalysis,
  isAutonomousMode,
  isExecutingPlaybook,
  onConfirmExecute,
}) => {
  const [forecast, setForecast] = useState<SoarImpactForecastResult | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [checkedSafeguards, setCheckedSafeguards] = useState<Record<number, boolean>>({});

  const fetchForecast = useCallback(
    async (signal?: AbortSignal) => {
      setIsLoading(true);
      setErrorMsg(null);
      setCheckedSafeguards({});
      try {
        const res = await fetch('/api/gemini/soar-impact-forecast', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal,
          body: JSON.stringify({
            playbook,
            firewalls,
            edrSensors,
            latestAnalysis,
            executionScope,
            targetStepNumber,
            isAutonomousMode,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(
            typeof data?.error === 'string' && data.error.trim()
              ? data.error
              : `Impact forecast request failed (HTTP ${res.status}).`
          );
        }
        setForecast(data as SoarImpactForecastResult);
      } catch (err) {
        if ((err as Error)?.name === 'AbortError') return;
        setForecast(null);
        setErrorMsg(
          err instanceof Error
            ? err.message
            : 'Unable to compute AI network impact forecast.'
        );
      } finally {
        setIsLoading(false);
      }
    },
    [
      playbook,
      firewalls,
      edrSensors,
      latestAnalysis,
      executionScope,
      targetStepNumber,
      isAutonomousMode,
    ]
  );

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    void fetchForecast(controller.signal);
    return () => controller.abort();
  }, [isOpen, fetchForecast]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const allCompleted =
    executionScope === 'FULL_PLAYBOOK'
      ? playbook.steps.every((s) => s.status === 'completed')
      : playbook.steps.find((s) => s.stepNumber === targetStepNumber)?.status === 'completed';

  const riskStyles = (tier?: SoarImpactForecastResult['riskTier']) => {
    switch (tier) {
      case 'CRITICAL':
        return { text: 'text-rose-300', border: 'border-rose-700/80', bg: 'bg-rose-950/35' };
      case 'ELEVATED':
        return { text: 'text-amber-300', border: 'border-amber-700/80', bg: 'bg-amber-950/30' };
      case 'MODERATE':
        return { text: 'text-cyan-300', border: 'border-cyan-700/80', bg: 'bg-cyan-950/25' };
      default:
        return { text: 'text-emerald-300', border: 'border-emerald-700/80', bg: 'bg-emerald-950/25' };
    }
  };

  const activeRiskStyle = riskStyles(forecast?.riskTier);

  const toggleSafeguard = (idx: number) => {
    setCheckedSafeguards((prev) => ({ ...prev, [idx]: !prev[idx] }));
  };

  const handleConfirm = () => {
    onConfirmExecute();
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Autonomous SOAR Impact Forecast"
    >
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-slate-950/80 backdrop-blur-xs"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Modal Container */}
      <div className="relative z-10 w-full max-w-4xl max-h-[90vh] bg-slate-900 border border-slate-800 rounded-xl shadow-2xl flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-5 py-4 bg-slate-950 border-b border-slate-800 flex items-start justify-between gap-4">
          <div className="space-y-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
              <span className="text-cyan-300 font-semibold">{playbook.playbookId}</span>
              <span aria-hidden="true">·</span>
              <span>
                {executionScope === 'SINGLE_STEP' && targetStepNumber
                  ? `Step #${targetStepNumber} Blast-Radius Preview`
                  : `Full Playbook (${playbook.steps.length} Steps)`}
              </span>
              {forecast && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="text-emerald-400 tabular-nums">
                    AI Confidence {Math.round(forecast.confidencePct)}%
                  </span>
                </>
              )}
            </div>
            <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>Autonomous SOAR Impact Forecast — {playbook.title}</span>
            </h2>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void fetchForecast()}
              disabled={isLoading}
              title="Recompute AI Impact Forecast"
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 transition-colors disabled:opacity-50 cursor-pointer whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${isLoading ? 'animate-spin' : ''}`} />
              <span>Re-Forecast</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close Autonomous SOAR Impact Forecast"
              className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-100 transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {isLoading ? (
            <div className="space-y-4">
              <div className="p-4 rounded-lg bg-slate-950 border border-cyan-900/60 flex items-center gap-3 font-mono text-xs text-cyan-200">
                <Loader2 className="w-4 h-4 text-cyan-400 animate-spin shrink-0" />
                <span>
                  Running predictive AI blast-radius simulation across {firewalls.length} firewalls,{' '}
                  {edrSensors.length} EDR sensors, and active enterprise sessions…
                </span>
              </div>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                {[0, 1, 2, 3].map((k) => (
                  <div
                    key={k}
                    className="h-20 rounded-lg bg-slate-950 border border-slate-800 animate-pulse"
                  />
                ))}
              </div>
              <div className="h-36 rounded-lg bg-slate-950 border border-slate-800 animate-pulse" />
              <div className="h-32 rounded-lg bg-slate-950 border border-slate-800 animate-pulse" />
            </div>
          ) : errorMsg ? (
            <div className="p-5 rounded-lg bg-rose-950/30 border border-rose-800/80 space-y-3">
              <div className="flex items-center gap-2 text-sm font-bold text-rose-200">
                <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
                <span>AI Impact Forecast Unavailable</span>
              </div>
              <p className="text-xs font-mono text-rose-200/90 leading-relaxed">{errorMsg}</p>
              <div className="flex flex-wrap items-center gap-2 pt-1 font-mono text-xs">
                <button
                  type="button"
                  onClick={() => void fetchForecast()}
                  className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>Retry AI Forecast</span>
                </button>
              </div>
            </div>
          ) : forecast ? (
            <>
              {/* Executive Verdict Banner */}
              <div
                className={`p-4 rounded-lg border ${activeRiskStyle.bg} ${activeRiskStyle.border} space-y-1.5`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs">
                  <span className={`font-bold flex items-center gap-1.5 ${activeRiskStyle.text}`}>
                    {forecast.riskTier === 'LOW' ? (
                      <ShieldCheck className="w-4 h-4 shrink-0" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 shrink-0" />
                    )}
                    <span>PREDICTED DISRUPTION RISK: {forecast.riskTier}</span>
                  </span>
                  <span className="text-slate-400 tabular-nums text-[11px]">
                    Forecast {forecast.forecastId} · Rollback Readiness{' '}
                    <strong className="text-emerald-300">
                      {Math.round(forecast.rollbackReadinessScore)}%
                    </strong>
                  </span>
                </div>
                <p className="text-xs text-slate-200 leading-relaxed">
                  {forecast.executiveVerdict}
                </p>
              </div>

              {/* 4 Key Impact KPIs */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
                <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                  <div className="text-[10.5px] text-slate-400 flex items-center gap-1 font-sans">
                    <Activity className="w-3.5 h-3.5 text-rose-400" />
                    <span>Throughput Delta</span>
                  </div>
                  <div
                    className={`text-xl font-bold tabular-nums ${
                      Math.abs(forecast.predictedThroughputDeltaPct) >= 12
                        ? 'text-rose-400'
                        : Math.abs(forecast.predictedThroughputDeltaPct) >= 5
                        ? 'text-amber-300'
                        : 'text-emerald-400'
                    }`}
                  >
                    {forecast.predictedThroughputDeltaPct > 0
                      ? `-${forecast.predictedThroughputDeltaPct.toFixed(1)}%`
                      : `${forecast.predictedThroughputDeltaPct.toFixed(1)}%`}
                  </div>
                  <div className="text-[10px] text-slate-500">Projected transient dip</div>
                </div>

                <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                  <div className="text-[10.5px] text-slate-400 flex items-center gap-1 font-sans">
                    <Clock className="w-3.5 h-3.5 text-amber-400" />
                    <span>Latency Spike</span>
                  </div>
                  <div className="text-xl font-bold tabular-nums text-amber-300">
                    +{Math.abs(forecast.predictedLatencySpikeMs).toFixed(1)}{' '}
                    <span className="text-xs font-normal text-slate-400">ms</span>
                  </div>
                  <div className="text-[10px] text-slate-500">During state-table sync</div>
                </div>

                <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                  <div className="text-[10.5px] text-slate-400 flex items-center gap-1 font-sans">
                    <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Impacted Sessions</span>
                  </div>
                  <div className="text-xl font-bold tabular-nums text-cyan-300">
                    {forecast.affectedSessionsEstimate.toLocaleString()}
                  </div>
                  <div className="text-[10px] text-slate-500">Active flows re-evaluated</div>
                </div>

                <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                  <div className="text-[10.5px] text-slate-400 flex items-center gap-1 font-sans">
                    <RotateCcw className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Recovery Window</span>
                  </div>
                  <div className="text-xl font-bold tabular-nums text-emerald-400">
                    {Math.round(forecast.estimatedRecoveryWindowSec)}s
                  </div>
                  <div className="text-[10px] text-slate-500">Mean stabilization SLA</div>
                </div>
              </div>

              {/* Network-Wide Service Degradation Forecast */}
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-3">
                <div className="flex items-center justify-between text-xs font-mono pb-2 border-b border-slate-800">
                  <span className="font-bold text-slate-100">
                    Predicted Network-Wide Service Degradation by Enclave
                  </span>
                  <span className="text-slate-400 tabular-nums">
                    {forecast.impactedServices.length} Services Modeled
                  </span>
                </div>

                <div className="space-y-3">
                  {forecast.impactedServices.map((svc, idx) => {
                    const pct = Math.max(0, Math.min(100, Number(svc.degradationPct) || 0));
                    const barColor =
                      svc.severity === 'HIGH'
                        ? 'bg-rose-500'
                        : svc.severity === 'MODERATE'
                        ? 'bg-amber-400'
                        : 'bg-emerald-400';
                    const sevColor =
                      svc.severity === 'HIGH'
                        ? 'text-rose-300'
                        : svc.severity === 'MODERATE'
                        ? 'text-amber-300'
                        : 'text-emerald-400';

                    return (
                      <div
                        key={`${svc.serviceName}-${idx}`}
                        className="space-y-1.5 pb-2.5 border-b border-slate-800/70 last:border-b-0 last:pb-0"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                          <div className="flex items-center gap-2">
                            <span className="font-bold text-slate-100">{svc.serviceName}</span>
                            <span className="text-slate-500">·</span>
                            <span className="text-slate-400 text-[11px]">{svc.tier}</span>
                          </div>
                          <div className="flex items-center gap-2 tabular-nums">
                            <span className={`font-bold text-[11px] ${sevColor}`}>
                              {svc.severity} ({pct.toFixed(1)}% degradation)
                            </span>
                          </div>
                        </div>

                        <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden">
                          <div
                            className={`h-full ${barColor} transition-all duration-300`}
                            style={{ width: `${Math.max(4, pct)}%` }}
                          />
                        </div>

                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 text-[11px] text-slate-400">
                          <span>{svc.impactMechanism}</span>
                          <span className="font-mono text-cyan-300 shrink-0">
                            Failover: {svc.failoverPath}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Per-Step Blast Radius Table */}
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-3">
                <div className="flex items-center justify-between text-xs font-mono pb-2 border-b border-slate-800">
                  <span className="font-bold text-slate-100">
                    Per-Step Blast Radius &amp; Rollback Assessment
                  </span>
                  <span className="text-slate-400">Ordered Execution Sequence</span>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs font-mono border-collapse">
                    <thead>
                      <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-500">
                        <th className="py-2 pr-3">Step / Platform</th>
                        <th className="py-2 px-3">Action</th>
                        <th className="py-2 px-3 text-right">Throughput Δ</th>
                        <th className="py-2 pl-3 text-right">Reversible</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {forecast.stepBlastRadius.map((step) => (
                        <tr key={step.stepNumber}>
                          <td className="py-2.5 pr-3 align-top whitespace-nowrap">
                            <span className="text-cyan-300 font-bold">#{step.stepNumber}</span>{' '}
                            <span className="text-slate-300">{step.targetPlatform}</span>
                          </td>
                          <td className="py-2.5 px-3 align-top">
                            <div className="text-slate-100 font-sans font-semibold">
                              {step.actionName}
                            </div>
                            <div className="text-[11px] text-slate-400 font-sans mt-0.5">
                              {step.riskNote}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 align-top text-right tabular-nums whitespace-nowrap text-amber-300 font-semibold">
                            {step.throughputImpactPct > 0
                              ? `-${step.throughputImpactPct.toFixed(1)}%`
                              : `${step.throughputImpactPct.toFixed(1)}%`}
                          </td>
                          <td className="py-2.5 pl-3 align-top text-right whitespace-nowrap">
                            <span
                              className={
                                step.reversible
                                  ? 'text-emerald-400 font-semibold'
                                  : 'text-rose-400 font-bold'
                              }
                            >
                              {step.reversible ? 'Instant Rollback' : 'Manual Restore'}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Pre-Execution Operator Safeguards */}
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2.5">
                <div className="text-xs font-mono font-bold text-slate-100">
                  Pre-Execution Operator Safeguards (Optional Verification Checklist)
                </div>
                <div className="space-y-2">
                  {forecast.preExecutionSafeguards.map((sg, idx) => (
                    <label
                      key={idx}
                      className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer"
                    >
                      <input
                        type="checkbox"
                        checked={Boolean(checkedSafeguards[idx])}
                        onChange={() => toggleSafeguard(idx)}
                        className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-400"
                      />
                      <span className={checkedSafeguards[idx] ? 'text-emerald-300 line-through' : ''}>
                        {sg}
                      </span>
                    </label>
                  ))}
                </div>
              </div>
            </>
          ) : null}
        </div>

        {/* Sticky Footer */}
        <div className="px-5 py-3.5 bg-slate-950 border-t border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3 font-mono text-xs">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>
              {allCompleted
                ? 'Selected scope is already enforced.'
                : 'Review AI degradation forecast above before authorizing kernel/firewall changes.'}
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
            >
              Cancel / Review Steps
            </button>

            <button
              type="button"
              onClick={handleConfirm}
              disabled={isExecutingPlaybook || allCompleted}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold transition-colors disabled:opacity-50 cursor-pointer whitespace-nowrap"
            >
              <Zap className="w-3.5 h-3.5" />
              <span>
                {allCompleted
                  ? 'Already Enforced'
                  : executionScope === 'SINGLE_STEP' && targetStepNumber
                  ? `Confirm & Execute Step #${targetStepNumber}`
                  : 'Confirm & Execute Playbook'}
              </span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
