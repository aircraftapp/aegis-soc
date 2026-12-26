import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Zap,
} from 'lucide-react';
import type { ZtnaAccessPolicy, ZtnaLiveSession } from './ZtnaManagementConsole';

export interface BehavioralRiskSignal {
  sessionId: string;
  edrDelta: number; // 0 - 40
  geoVelocityRisk: number; // 0 - 25
  lateralBurstRisk: number; // 0 - 20
  postureDriftRisk: number; // 0 - 15
  compositeRiskScore: number; // 0 - 100
  recommendedAction: 'PERMIT_CONTINUOUS' | 'STEP_UP_MFA' | 'ISOLATE_QUARANTINE';
  matchedPolicyId: string;
  matchedPolicyName: string;
  history: number[];
}

export interface PolicyAutoAdjustmentEvent {
  id: string;
  timestampUtc: string;
  sessionId: string;
  userEmail: string;
  policyId: string;
  policyName: string;
  riskScore: number;
  previousAction: ZtnaAccessPolicy['action'];
  adjustedAction: ZtnaAccessPolicy['action'];
  previousReEvalSec: number;
  adjustedReEvalSec: number;
  triggerReason: string;
  enforcementCli: string;
}

interface ZtnaBehavioralAutoAdjustPanelProps {
  policies: ZtnaAccessPolicy[];
  sessions: ZtnaLiveSession[];
  onApplyAutoAdjustment: (payload: {
    policyId: string;
    nextAction: ZtnaAccessPolicy['action'];
    nextReEvalSec: number;
    nextMaxAnomalyScore: number;
    sessionId: string;
    nextSessionStatus: ZtnaLiveSession['sessionStatus'];
    nextTrustScore: number;
    notification: string;
  }) => void;
  onRollbackAdjustment: (event: PolicyAutoAdjustmentEvent) => void;
}

function computeSessionBehavioralRisk(
  session: ZtnaLiveSession,
  policies: ZtnaAccessPolicy[],
  injectedSpike: number
): BehavioralRiskSignal {
  const edrDelta = Math.min(40, Math.round(session.postureState.edrAnomalyScore * 0.52) + Math.round(injectedSpike * 0.55));
  const geoVelocityRisk =
    session.geoCountry === 'RU' || session.geoCountry === 'CN' || session.geoCountry === 'KP'
      ? 24
      : injectedSpike >= 40
      ? 21
      : session.sessionStatus === 'POSTURE_DRIFT'
      ? 12
      : 3;
  const lateralBurstRisk =
    session.sessionStatus === 'QUARANTINED'
      ? 18
      : Math.min(20, Math.round(injectedSpike * 0.35) + (session.postureState.knownCvesCount > 0 ? 7 : 2));
  const postureDriftRisk =
    (!session.postureState.tpmVerified ? 8 : 0) +
    (!session.postureState.diskEncrypted ? 4 : 0) +
    (!session.postureState.edrActive ? 3 : 0);

  const compositeRiskScore = Math.max(
    4,
    Math.min(100, edrDelta + geoVelocityRisk + lateralBurstRisk + postureDriftRisk)
  );

  const matchedPolicy =
    policies.find((p) => p.enclave.toLowerCase() === session.enclave.toLowerCase()) ||
    policies[0];

  const recommendedAction: BehavioralRiskSignal['recommendedAction'] =
    compositeRiskScore >= 70
      ? 'ISOLATE_QUARANTINE'
      : compositeRiskScore >= 40
      ? 'STEP_UP_MFA'
      : 'PERMIT_CONTINUOUS';

  return {
    sessionId: session.sessionId,
    edrDelta,
    geoVelocityRisk,
    lateralBurstRisk,
    postureDriftRisk,
    compositeRiskScore,
    recommendedAction,
    matchedPolicyId: matchedPolicy?.id || 'ZTNA-POL-01',
    matchedPolicyName: matchedPolicy?.name || 'Core ZTNA Policy',
    history: [
      Math.max(5, compositeRiskScore - 16),
      Math.max(5, compositeRiskScore - 11),
      Math.max(5, compositeRiskScore - 6),
      Math.max(5, compositeRiskScore - 3),
      compositeRiskScore,
    ],
  };
}

export const ZtnaBehavioralAutoAdjustPanel: React.FC<ZtnaBehavioralAutoAdjustPanelProps> = ({
  policies,
  sessions,
  onApplyAutoAdjustment,
  onRollbackAdjustment,
}) => {
  const [autoAdjustArmed, setAutoAdjustArmed] = useState(true);
  const [continuousScoringLive, setContinuousScoringLive] = useState(true);
  const [stepUpThreshold, setStepUpThreshold] = useState(40);
  const [quarantineThreshold, setQuarantineThreshold] = useState(70);
  const [injectedSpikes, setInjectedSpikes] = useState<Record<string, number>>({});
  const [riskJitter, setRiskJitter] = useState<Record<string, number>>({});
  const [adjustmentLog, setAdjustmentLog] = useState<PolicyAutoAdjustmentEvent[]>([]);

  // Gentle live behavioral telemetry evaluation loop
  useEffect(() => {
    if (!continuousScoringLive) return;
    const interval = window.setInterval(() => {
      setRiskJitter((prev) => {
        const next: Record<string, number> = { ...prev };
        sessions.forEach((s, idx) => {
          const phase = ((Date.now() / 1000 + idx * 1.7) % 6) - 3;
          next[s.sessionId] = Math.round(phase);
        });
        return next;
      });
    }, 3200);
    return () => window.clearInterval(interval);
  }, [continuousScoringLive, sessions]);

  const evaluatedSignals = useMemo(() => {
    return sessions.map((session) => {
      const spike = injectedSpikes[session.sessionId] || 0;
      const jitter = riskJitter[session.sessionId] || 0;
      const base = computeSessionBehavioralRisk(session, policies, spike);
      const score = Math.max(4, Math.min(100, base.compositeRiskScore + jitter));
      const recommendedAction: BehavioralRiskSignal['recommendedAction'] =
        score >= quarantineThreshold
          ? 'ISOLATE_QUARANTINE'
          : score >= stepUpThreshold
          ? 'STEP_UP_MFA'
          : 'PERMIT_CONTINUOUS';
      return {
        session,
        signal: {
          ...base,
          compositeRiskScore: score,
          recommendedAction,
          history: [...base.history.slice(0, 4), score],
        },
      };
    });
  }, [sessions, policies, injectedSpikes, riskJitter, stepUpThreshold, quarantineThreshold]);

  const applyPolicyAdjustmentForSession = (
    session: ZtnaLiveSession,
    signal: BehavioralRiskSignal,
    triggerReason: string
  ) => {
    const policy = policies.find((p) => p.id === signal.matchedPolicyId);
    if (!policy) return;

    const nextReEvalSec =
      signal.recommendedAction === 'ISOLATE_QUARANTINE'
        ? 10
        : signal.recommendedAction === 'STEP_UP_MFA'
        ? 15
        : 60;
    const nextMaxAnomalyScore =
      signal.recommendedAction === 'ISOLATE_QUARANTINE'
        ? 10
        : signal.recommendedAction === 'STEP_UP_MFA'
        ? 15
        : 25;
    const nextSessionStatus: ZtnaLiveSession['sessionStatus'] =
      signal.recommendedAction === 'ISOLATE_QUARANTINE'
        ? 'QUARANTINED'
        : signal.recommendedAction === 'STEP_UP_MFA'
        ? 'STEP_UP_REQUIRED'
        : 'AUTHENTICATED';
    const nextTrustScore = Math.max(6, Math.min(98, 100 - signal.compositeRiskScore));

    const enforcementCli =
      signal.recommendedAction === 'ISOLATE_QUARANTINE'
        ? `pfctl -t ztna_quarantine -T add ${session.clientIp} && nft add element inet filter ztna_drop { ${session.clientIp} }`
        : signal.recommendedAction === 'STEP_UP_MFA'
        ? `ztna-pdp enforce --session ${session.sessionId} --require-webauthn-fido2 --reeval ${nextReEvalSec}s`
        : `ztna-pdp restore --session ${session.sessionId} --policy ${policy.id} --reeval 60s`;

    const logItem: PolicyAutoAdjustmentEvent = {
      id: `ADJ-${Date.now().toString().slice(-5)}`,
      timestampUtc: `${new Date().toISOString().slice(11, 19)} UTC`,
      sessionId: session.sessionId,
      userEmail: session.userEmail,
      policyId: policy.id,
      policyName: policy.name,
      riskScore: signal.compositeRiskScore,
      previousAction: policy.action,
      adjustedAction: signal.recommendedAction,
      previousReEvalSec: policy.reEvaluationIntervalSec,
      adjustedReEvalSec: nextReEvalSec,
      triggerReason,
      enforcementCli,
    };

    setAdjustmentLog((prev) => [logItem, ...prev].slice(0, 8));
    onApplyAutoAdjustment({
      policyId: policy.id,
      nextAction: signal.recommendedAction,
      nextReEvalSec,
      nextMaxAnomalyScore,
      sessionId: session.sessionId,
      nextSessionStatus,
      nextTrustScore,
      notification: `ZTNA Auto-Adjusted ${policy.id} (${policy.action} → ${signal.recommendedAction}, re-eval ${nextReEvalSec}s) for ${session.userEmail} at behavioral risk ${signal.compositeRiskScore}/100.`,
    });
  };

  const handleInjectRiskScenario = (
    session: ZtnaLiveSession,
    delta: number,
    reasonLabel: string
  ) => {
    setInjectedSpikes((prev) => ({ ...prev, [session.sessionId]: delta }));
    const previewSignal = computeSessionBehavioralRisk(session, policies, delta);
    const adjustedRec: BehavioralRiskSignal['recommendedAction'] =
      previewSignal.compositeRiskScore >= quarantineThreshold
        ? 'ISOLATE_QUARANTINE'
        : previewSignal.compositeRiskScore >= stepUpThreshold
        ? 'STEP_UP_MFA'
        : 'PERMIT_CONTINUOUS';

    if (autoAdjustArmed) {
      applyPolicyAdjustmentForSession(
        session,
        { ...previewSignal, recommendedAction: adjustedRec },
        reasonLabel
      );
    }
  };

  const handleReconcileAllPolicies = () => {
    evaluatedSignals.forEach(({ session, signal }) => {
      const policy = policies.find((p) => p.id === signal.matchedPolicyId);
      if (policy && policy.action !== signal.recommendedAction) {
        applyPolicyAdjustmentForSession(
          session,
          signal,
          `Continuous behavioral risk sweep (${signal.compositeRiskScore}/100)`
        );
      }
    });
  };

  const pendingAutoAdjustCount = evaluatedSignals.filter(({ signal }) => {
    const policy = policies.find((p) => p.id === signal.matchedPolicyId);
    return policy && policy.action !== signal.recommendedAction;
  }).length;

  return (
    <section
      aria-label="Continuous Behavioral Risk ZTNA Policy Auto-Adjustment"
      className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 sm:p-5 space-y-4"
    >
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Zap className="w-4 h-4 text-cyan-400 shrink-0" />
            <h2 className="text-sm font-bold text-slate-100">
              Continuous Behavioral Risk Scoring &amp; ZTNA Policy Auto-Adjustment
            </h2>
            <span
              className={`text-[11px] font-mono font-semibold ${
                autoAdjustArmed ? 'text-emerald-400' : 'text-amber-300'
              }`}
            >
              · {autoAdjustArmed ? 'Autonomous Enforcement ARMED' : 'Advisory Monitor Mode'}
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Continuously scores active sessions across EDR anomaly delta, geo-velocity, lateral burst, and TPM posture to dynamically tighten ZTNA policy actions and re-evaluation cadence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setContinuousScoringLive((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-medium whitespace-nowrap cursor-pointer transition-colors ${
              continuousScoringLive
                ? 'border-cyan-700 bg-cyan-950/60 text-cyan-300'
                : 'border-slate-700 bg-slate-950 text-slate-400'
            }`}
          >
            <Activity className="w-3.5 h-3.5" />
            <span>{continuousScoringLive ? 'Live Scoring: ON' : 'Live Scoring: PAUSED'}</span>
          </button>

          <button
            type="button"
            onClick={() => setAutoAdjustArmed((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-semibold whitespace-nowrap cursor-pointer transition-colors ${
              autoAdjustArmed
                ? 'border-emerald-700 bg-emerald-950/60 text-emerald-300'
                : 'border-amber-700 bg-amber-950/60 text-amber-300'
            }`}
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>{autoAdjustArmed ? 'Auto-Adjust: ARMED' : 'Auto-Adjust: MANUAL'}</span>
          </button>

          <button
            type="button"
            onClick={handleReconcileAllPolicies}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white whitespace-nowrap cursor-pointer transition-colors"
          >
            <Play className="w-3.5 h-3.5" />
            <span>
              Reconcile Policies{pendingAutoAdjustCount > 0 ? ` (${pendingAutoAdjustCount})` : ''}
            </span>
          </button>
        </div>
      </div>

      {/* Dynamic Risk Threshold Sliders */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 p-3 rounded-lg bg-slate-950/70 border border-slate-800 text-xs">
        <label className="space-y-1 block">
          <div className="flex items-center justify-between text-slate-300">
            <span className="flex items-center gap-1.5">
              <Sliders className="w-3.5 h-3.5 text-amber-400" />
              Step-Up FIDO2 MFA Auto-Adjust Threshold
            </span>
            <span className="font-mono font-bold text-amber-300 tabular-nums">
              Risk ≥ {stepUpThreshold}/100
            </span>
          </div>
          <input
            type="range"
            min={25}
            max={60}
            value={stepUpThreshold}
            onChange={(e) => setStepUpThreshold(Number(e.target.value))}
            className="w-full accent-amber-500"
          />
        </label>

        <label className="space-y-1 block">
          <div className="flex items-center justify-between text-slate-300">
            <span className="flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
              Quarantine &amp; Socket Sever Auto-Adjust Threshold
            </span>
            <span className="font-mono font-bold text-rose-400 tabular-nums">
              Risk ≥ {quarantineThreshold}/100
            </span>
          </div>
          <input
            type="range"
            min={61}
            max={92}
            value={quarantineThreshold}
            onChange={(e) => setQuarantineThreshold(Number(e.target.value))}
            className="w-full accent-rose-500"
          />
        </label>
      </div>

      {/* Session Continuous Behavioral Risk Matrix */}
      <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] text-slate-400 bg-slate-900/70">
              <th className="py-2.5 px-3 font-medium">Identity &amp; Enclave</th>
              <th className="py-2.5 px-3 font-medium">Behavioral Factors (EDR · Geo · Lateral · TPM)</th>
              <th className="py-2.5 px-3 font-medium text-right">Risk Score</th>
              <th className="py-2.5 px-3 font-medium">Policy State → Auto-Target</th>
              <th className="py-2.5 px-3 font-medium text-right">Behavioral Drill / Apply</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {evaluatedSignals.map(({ session, signal }) => {
              const policy = policies.find((p) => p.id === signal.matchedPolicyId);
              const needsAdjustment = policy && policy.action !== signal.recommendedAction;
              const scoreColor =
                signal.compositeRiskScore >= quarantineThreshold
                  ? 'text-rose-400'
                  : signal.compositeRiskScore >= stepUpThreshold
                  ? 'text-amber-300'
                  : 'text-emerald-400';

              return (
                <tr key={session.sessionId} className="hover:bg-slate-900/50 align-middle">
                  <td className="py-2.5 px-3">
                    <div className="font-semibold text-slate-100">{session.displayName}</div>
                    <div className="text-[11px] font-mono text-slate-400">
                      {session.userEmail} · {session.enclave}
                    </div>
                  </td>

                  <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300 tabular-nums whitespace-nowrap">
                    EDR {signal.edrDelta} · Geo {signal.geoVelocityRisk} · Lat {signal.lateralBurstRisk} · TPM {signal.postureDriftRisk}
                  </td>

                  <td className="py-2.5 px-3 text-right whitespace-nowrap">
                    <div className={`font-mono font-bold tabular-nums ${scoreColor}`}>
                      {signal.compositeRiskScore}/100
                    </div>
                    <div className="w-20 h-1.5 rounded-full bg-slate-800 ml-auto mt-1 overflow-hidden">
                      <div
                        className={`h-full rounded-full transition-all duration-300 ${
                          signal.compositeRiskScore >= quarantineThreshold
                            ? 'bg-rose-500'
                            : signal.compositeRiskScore >= stepUpThreshold
                            ? 'bg-amber-400'
                            : 'bg-emerald-500'
                        }`}
                        style={{ width: `${signal.compositeRiskScore}%` }}
                      />
                    </div>
                  </td>

                  <td className="py-2.5 px-3 font-mono text-[11px] whitespace-nowrap">
                    <div className="text-slate-300">
                      {policy?.id}: <span className="text-slate-400">{policy?.action}</span>
                    </div>
                    <div className="mt-0.5 flex items-center gap-1.5">
                      {needsAdjustment ? (
                        <span className="text-amber-300 font-semibold">
                          → {signal.recommendedAction}
                        </span>
                      ) : (
                        <span className="text-emerald-400 inline-flex items-center gap-1">
                          <CheckCircle2 className="w-3 h-3" />
                          Aligned ({signal.recommendedAction})
                        </span>
                      )}
                    </div>
                  </td>

                  <td className="py-2.5 px-3 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() =>
                          handleInjectRiskScenario(
                            session,
                            38,
                            'Elevated behavioral drift (impossible travel + off-hours query burst)'
                          )
                        }
                        className="px-2 py-1 rounded border border-amber-700/60 bg-amber-950/40 hover:bg-amber-900/60 text-[10px] font-mono text-amber-300 cursor-pointer transition-colors"
                      >
                        Step-Up Spike
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          handleInjectRiskScenario(
                            session,
                            72,
                            'Critical lateral movement & credential exfiltration anomaly'
                          )
                        }
                        className="px-2 py-1 rounded border border-rose-700/60 bg-rose-950/40 hover:bg-rose-900/60 text-[10px] font-mono text-rose-300 cursor-pointer transition-colors"
                      >
                        Critical Spike
                      </button>
                      {(injectedSpikes[session.sessionId] || 0) > 0 && (
                        <button
                          type="button"
                          onClick={() =>
                            handleInjectRiskScenario(session, 0, 'Behavioral baseline restored')
                          }
                          className="px-2 py-1 rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 text-[10px] font-mono text-slate-300 cursor-pointer"
                        >
                          Restore
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Autonomous Policy Adjustment Audit Log */}
      {adjustmentLog.length > 0 && (
        <div className="rounded-lg border border-slate-800 bg-slate-950/75 p-3 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-200 flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 text-cyan-400" />
              Recent Autonomous ZTNA Policy Adjustments ({adjustmentLog.length})
            </span>
            <span className="text-[11px] font-mono text-slate-400">
              Synced to OpenBSD PF / Linux nftables / SDP Gateways
            </span>
          </div>

          <div className="divide-y divide-slate-800/80 text-[11px] font-mono">
            {adjustmentLog.map((ev) => (
              <div
                key={ev.id}
                className="py-2 first:pt-1 last:pb-0 flex flex-col lg:flex-row lg:items-center justify-between gap-2"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-x-2 text-slate-200">
                    <span className="text-slate-500 tabular-nums">{ev.timestampUtc}</span>
                    <span className="text-cyan-300 font-semibold">{ev.policyId}</span>
                    <span>
                      {ev.previousAction} →{' '}
                      <strong className="text-amber-300">{ev.adjustedAction}</strong>
                    </span>
                    <span className="text-slate-400">
                      (re-eval {ev.previousReEvalSec}s → {ev.adjustedReEvalSec}s · risk {ev.riskScore}/100)
                    </span>
                  </div>
                  <div className="text-slate-400 truncate">{ev.triggerReason} · {ev.enforcementCli}</div>
                </div>

                <button
                  type="button"
                  onClick={() => {
                    onRollbackAdjustment(ev);
                    setInjectedSpikes((prev) => ({ ...prev, [ev.sessionId]: 0 }));
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-300 hover:text-white whitespace-nowrap shrink-0 cursor-pointer self-start lg:self-center"
                >
                  <RotateCcw className="w-3 h-3" />
                  <span>Rollback</span>
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
};
