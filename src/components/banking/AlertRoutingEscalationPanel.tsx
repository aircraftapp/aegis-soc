import React, { useMemo, useState } from 'react';
import {
  BellRing,
  Clock,
  Play,
  Plus,
  Send,
  Sliders,
  Trash2,
} from 'lucide-react';
import {
  PAYMENT_RAIL_LABELS,
  type EscalationRule,
  type FinancialInstitutionScope,
  type PaymentRailId,
  type QuietHoursConfig,
} from '../../data/centralBankOpsData';

interface AlertRoutingEscalationPanelProps {
  rules: EscalationRule[];
  quietHours: QuietHoursConfig;
  institutionScope: FinancialInstitutionScope;
  onUpdateRule: (rule: EscalationRule) => void;
  onAddRule: (rule: EscalationRule) => void;
  onDeleteRule: (ruleId: string) => void;
  onUpdateQuietHours: (next: QuietHoursConfig) => void;
  onDispatchSimulatedAlert: (summary: string, rail: PaymentRailId, hitsPerHr: number, sigma: number) => void;
}

const SEVERITY_RANK: Record<'CRITICAL' | 'HIGH' | 'MEDIUM', number> = {
  CRITICAL: 3,
  HIGH: 2,
  MEDIUM: 1,
};

function isHourInQuietWindow(hourUtc: number, startUtc: number, endUtc: number): boolean {
  if (startUtc === endUtc) return false;
  if (startUtc < endUtc) {
    return hourUtc >= startUtc && hourUtc < endUtc;
  }
  return hourUtc >= startUtc || hourUtc < endUtc;
}

export const AlertRoutingEscalationPanel: React.FC<AlertRoutingEscalationPanelProps> = ({
  rules,
  quietHours,
  institutionScope,
  onUpdateRule,
  onAddRule,
  onDeleteRule,
  onUpdateQuietHours,
  onDispatchSimulatedAlert,
}) => {
  const [showAddRule, setShowAddRule] = useState(false);
  const [newName, setNewName] = useState('');
  const [newRail, setNewRail] = useState<PaymentRailId | 'ALL_RAILS'>('FEDWIRE_CLS');
  const [newSeverity, setNewSeverity] = useState<'CRITICAL' | 'HIGH' | 'MEDIUM'>('HIGH');
  const [newHits, setNewHits] = useState('40000');
  const [newSigma, setNewSigma] = useState('3.0');
  const [newOverrideQuiet, setNewOverrideQuiet] = useState(true);

  // Simulator state
  const [simRail, setSimRail] = useState<PaymentRailId>('TARGET2_T2S');
  const [simSeverity, setSimSeverity] = useState<'CRITICAL' | 'HIGH' | 'MEDIUM'>('CRITICAL');
  const [simHits, setSimHits] = useState(84000);
  const [simSigma, setSimSigma] = useState(4.1);
  const [simHourUtc, setSimHourUtc] = useState(23);
  const [simNotice, setSimNotice] = useState<string | null>(null);

  const visibleRules = useMemo(() => {
    return rules.filter((r) => {
      if (institutionScope === 'ALL' || r.institutionScope === 'ALL') return true;
      return r.institutionScope === institutionScope;
    });
  }, [rules, institutionScope]);

  const simulationVerdict = useMemo(() => {
    const inQuietHours =
      quietHours.enabled &&
      isHourInQuietWindow(simHourUtc, quietHours.startHourUtc, quietHours.endHourUtc);
    const inTarget2Window = simHourUtc >= 6 && simHourUtc < 17;
    const inRbiWindow = simHourUtc >= 3 && simHourUtc < 13;

    const matchedRules = visibleRules.filter((r) => {
      if (!r.enabled) return false;
      const railMatch = r.targetRail === 'ALL_RAILS' || r.targetRail === simRail;
      const sevMatch = SEVERITY_RANK[simSeverity] >= SEVERITY_RANK[r.minSeverity];
      const volMatch =
        simHits >= r.volumetricThresholdHitsPerHr || simSigma >= r.sigmaThreshold;
      return railMatch && sevMatch && volMatch;
    });

    const primaryRule = matchedRules[0] || null;
    let quietOverrideReason: string | null = null;
    let suppressed = false;

    if (primaryRule && inQuietHours) {
      if (primaryRule.overrideQuietHours) {
        quietOverrideReason = 'Rule has mandatory quiet-hours bypass enabled.';
      } else if (
        quietHours.bypassForCriticalSwift &&
        simRail === 'SWIFT_CSP' &&
        simSeverity === 'CRITICAL'
      ) {
        quietOverrideReason = 'Critical SWIFT Alliance enclave bypasses quiet hours.';
      } else if (
        quietHours.bypassDuringTarget2Window &&
        simRail === 'TARGET2_T2S' &&
        inTarget2Window
      ) {
        quietOverrideReason = 'Active TARGET2 settlement window overrides quiet hours.';
      } else if (
        quietHours.bypassDuringRbiRtgsWindow &&
        simRail === 'RBI_RTGS_NEFT' &&
        inRbiWindow
      ) {
        quietOverrideReason = 'Active RBI RTGS window overrides quiet hours.';
      } else {
        suppressed = true;
      }
    }

    return {
      inQuietHours,
      primaryRule,
      matchedCount: matchedRules.length,
      quietOverrideReason,
      suppressed,
    };
  }, [visibleRules, quietHours, simRail, simSeverity, simHits, simSigma, simHourUtc]);

  const handleCreateRule = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    const rule: EscalationRule = {
      id: `ESC-${String(Date.now()).slice(-4)}`,
      name: newName.trim(),
      enabled: true,
      institutionScope,
      targetRail: newRail,
      minSeverity: newSeverity,
      volumetricThresholdHitsPerHr: Math.max(1000, Number(newHits) || 25000),
      sigmaThreshold: Math.max(1.0, Number(newSigma) || 2.5),
      overrideQuietHours: newOverrideQuiet,
      settlementWindowPriority: newOverrideQuiet,
      steps: [
        {
          tier: 'Tier-1 SOC',
          channel: 'PagerDuty Financial Perimeter Queue',
          delayMinutes: 0,
          autoPage: true,
        },
        {
          tier: 'Payment Rail Ops',
          channel: 'Clearing & Treasury Ops Bridge',
          delayMinutes: 10,
          autoPage: true,
        },
        {
          tier: 'Bank CISO',
          channel: 'CISO FIDO2 Alert Portal',
          delayMinutes: 25,
          autoPage: true,
        },
        {
          tier: 'Central Bank / CERT Desk',
          channel: 'Regulatory Notification Prep Webhook',
          delayMinutes: 60,
          autoPage: false,
        },
      ],
    };
    onAddRule(rule);
    setNewName('');
    setShowAddRule(false);
  };

  return (
    <div className="space-y-6" data-testid="alert-routing-escalation-panel">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">
            Custom Alert Routing &amp; Escalation Matrix
          </h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Configure volumetric thresholds, settlement-window quiet-hour overrides, and four-tier Central Bank / Bank CISO escalation chains.
          </p>
        </div>

        <button
          type="button"
          onClick={() => setShowAddRule((p) => !p)}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg bg-cyan-500 text-slate-950 hover:bg-cyan-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          Add Escalation Rule
        </button>
      </div>

      {/* Add Rule Form */}
      {showAddRule && (
        <form
          onSubmit={handleCreateRule}
          className="p-4 rounded-xl bg-slate-900/90 border border-slate-700 grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
        >
          <div className="md:col-span-4">
            <label className="block text-xs text-slate-400 mb-1">Escalation Rule Name</label>
            <input
              type="text"
              required
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="e.g. Fedwire / CLS Liquidity Cutoff Surge"
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-xs text-slate-400 mb-1">Target Rail</label>
            <select
              value={newRail}
              onChange={(e) => setNewRail(e.target.value as PaymentRailId | 'ALL_RAILS')}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-xs text-slate-100"
            >
              <option value="ALL_RAILS">All Rails</option>
              {Object.entries(PAYMENT_RAIL_LABELS).map(([k, label]) => (
                <option key={k} value={k}>
                  {label}
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-1">
            <label className="block text-xs text-slate-400 mb-1">Min Sev</label>
            <select
              value={newSeverity}
              onChange={(e) => setNewSeverity(e.target.value as 'CRITICAL' | 'HIGH' | 'MEDIUM')}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2 py-2 text-xs text-slate-100"
            >
              <option value="CRITICAL">Crit</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Med</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <label className="block text-xs text-slate-400 mb-1">Volumetric (hits/h)</label>
            <input
              type="number"
              min={1000}
              step={1000}
              value={newHits}
              onChange={(e) => setNewHits(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-100"
            />
          </div>
          <div className="md:col-span-1">
            <label className="block text-xs text-slate-400 mb-1">Sigma (σ)</label>
            <input
              type="number"
              min={1}
              max={10}
              step={0.1}
              value={newSigma}
              onChange={(e) => setNewSigma(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2 py-2 text-xs font-mono text-slate-100"
            />
          </div>
          <div className="md:col-span-2 flex items-center gap-2">
            <button
              type="submit"
              className="flex-1 px-3 py-2 rounded-lg bg-emerald-500 text-slate-950 text-xs font-semibold hover:bg-emerald-400 whitespace-nowrap cursor-pointer"
            >
              Save Rule
            </button>
            <button
              type="button"
              onClick={() => setShowAddRule(false)}
              className="px-3 py-2 rounded-lg border border-slate-700 text-slate-300 text-xs hover:bg-slate-800 whitespace-nowrap cursor-pointer"
            >
              Cancel
            </button>
          </div>
          <div className="md:col-span-12">
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={newOverrideQuiet}
                onChange={(e) => setNewOverrideQuiet(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950 text-cyan-500"
              />
              Bypass Quiet Hours during active Central Bank / RTGS settlement windows
            </label>
          </div>
        </form>
      )}

      {/* Top Split: Quiet Hours Policy + Live Escalation Simulator */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        {/* Quiet Hours & Settlement Window Overrides */}
        <div className="xl:col-span-5 rounded-xl bg-slate-900/70 border border-slate-800 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Clock className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-semibold text-slate-100">
                Quiet Hours &amp; Settlement Overrides
              </h3>
            </div>
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={quietHours.enabled}
                onChange={(e) =>
                  onUpdateQuietHours({ ...quietHours, enabled: e.target.checked })
                }
                className="rounded border-slate-700 bg-slate-950 text-cyan-500"
              />
              Enabled
            </label>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Start Hour (UTC)</label>
              <input
                type="number"
                min={0}
                max={23}
                value={quietHours.startHourUtc}
                onChange={(e) =>
                  onUpdateQuietHours({
                    ...quietHours,
                    startHourUtc: Math.min(23, Math.max(0, Number(e.target.value) || 0)),
                  })
                }
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono tabular-nums text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">End Hour (UTC)</label>
              <input
                type="number"
                min={0}
                max={23}
                value={quietHours.endHourUtc}
                onChange={(e) =>
                  onUpdateQuietHours({
                    ...quietHours,
                    endHourUtc: Math.min(23, Math.max(0, Number(e.target.value) || 0)),
                  })
                }
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono tabular-nums text-slate-100"
              />
            </div>
          </div>

          <div className="space-y-2.5 pt-1 text-xs text-slate-300">
            <label className="flex items-start gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={quietHours.bypassDuringTarget2Window}
                onChange={(e) =>
                  onUpdateQuietHours({
                    ...quietHours,
                    bypassDuringTarget2Window: e.target.checked,
                  })
                }
                className="mt-0.5 rounded border-slate-700 bg-slate-950 text-cyan-500"
              />
              <span>
                Never mute alerts during <strong className="text-slate-100">TARGET2 / T2S Settlement Window</strong> (06:00–17:00 UTC)
              </span>
            </label>
            <label className="flex items-start gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={quietHours.bypassDuringRbiRtgsWindow}
                onChange={(e) =>
                  onUpdateQuietHours({
                    ...quietHours,
                    bypassDuringRbiRtgsWindow: e.target.checked,
                  })
                }
                className="mt-0.5 rounded border-slate-700 bg-slate-950 text-cyan-500"
              />
              <span>
                Never mute alerts during <strong className="text-slate-100">RBI RTGS / INFINET Clearing</strong> (03:00–13:00 UTC)
              </span>
            </label>
            <label className="flex items-start gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={quietHours.bypassForCriticalSwift}
                onChange={(e) =>
                  onUpdateQuietHours({
                    ...quietHours,
                    bypassForCriticalSwift: e.target.checked,
                  })
                }
                className="mt-0.5 rounded border-slate-700 bg-slate-950 text-cyan-500"
              />
              <span>
                Always bypass quiet hours for <strong className="text-slate-100">Critical SWIFT Alliance / ISO 20022</strong> anomalies
              </span>
            </label>
          </div>
        </div>

        {/* Live Escalation Path Simulator */}
        <div className="xl:col-span-7 rounded-xl bg-slate-900/70 border border-slate-800 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Play className="w-4 h-4 text-emerald-400" />
              <h3 className="text-sm font-semibold text-slate-100">
                Live Escalation Path Simulator
              </h3>
            </div>
            {simulationVerdict.primaryRule && !simulationVerdict.suppressed && (
              <button
                type="button"
                onClick={() => {
                  onDispatchSimulatedAlert(
                    `[${simulationVerdict.primaryRule?.id}] Routed ${simSeverity} volumetric surge (${simHits.toLocaleString()} hits/h, +${simSigma.toFixed(1)}σ) on ${PAYMENT_RAIL_LABELS[simRail]}`,
                    simRail,
                    simHits,
                    simSigma
                  );
                  setSimNotice(
                    `Dispatched live drill alert via ${simulationVerdict.primaryRule?.id} into telemetry stream and compliance audit log.`
                  );
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500 text-slate-950 text-xs font-semibold hover:bg-emerald-400 whitespace-nowrap cursor-pointer"
              >
                <Send className="w-3.5 h-3.5" />
                Dispatch Live Drill
              </button>
            )}
          </div>

          {simNotice && (
            <div className="text-xs text-emerald-300 bg-emerald-950/40 border border-emerald-800/60 px-3 py-2 rounded-lg">
              {simNotice}
            </div>
          )}

          <div className="grid grid-cols-2 md:grid-cols-5 gap-2.5">
            <div className="col-span-2">
              <label className="block text-[11px] text-slate-400 mb-1">Simulated Rail</label>
              <select
                value={simRail}
                onChange={(e) => setSimRail(e.target.value as PaymentRailId)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100"
              >
                {Object.entries(PAYMENT_RAIL_LABELS).map(([k, label]) => (
                  <option key={k} value={k}>
                    {label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">Severity</label>
              <select
                value={simSeverity}
                onChange={(e) => setSimSeverity(e.target.value as 'CRITICAL' | 'HIGH' | 'MEDIUM')}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2 py-1.5 text-xs text-slate-100"
              >
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">Hits / Hour</label>
              <input
                type="number"
                step={5000}
                value={simHits}
                onChange={(e) => setSimHits(Number(e.target.value) || 0)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono tabular-nums text-slate-100"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">UTC Hour / σ</label>
              <div className="grid grid-cols-2 gap-1">
                <input
                  type="number"
                  min={0}
                  max={23}
                  value={simHourUtc}
                  onChange={(e) => setSimHourUtc(Math.min(23, Math.max(0, Number(e.target.value) || 0)))}
                  aria-label="Simulated UTC hour"
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2 py-1.5 text-xs font-mono tabular-nums text-slate-100"
                />
                <input
                  type="number"
                  min={0.5}
                  max={10}
                  step={0.1}
                  value={simSigma}
                  onChange={(e) => setSimSigma(Number(e.target.value) || 0)}
                  aria-label="Simulated sigma z-score"
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2 py-1.5 text-xs font-mono tabular-nums text-slate-100"
                />
              </div>
            </div>
          </div>

          {/* Verdict Output */}
          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2.5 text-xs">
            {!simulationVerdict.primaryRule ? (
              <div className="text-slate-400">
                No enabled escalation rule matched this threshold ({simHits.toLocaleString()} hits/h, +{simSigma.toFixed(1)}σ on {PAYMENT_RAIL_LABELS[simRail]}). Event remains in passive SIEM telemetry.
              </div>
            ) : simulationVerdict.suppressed ? (
              <div className="text-amber-300">
                Matched <span className="font-mono font-semibold">{simulationVerdict.primaryRule.id}</span> ({simulationVerdict.primaryRule.name}), but paging is deferred by Quiet Hours ({String(quietHours.startHourUtc).padStart(2, '0')}:00–{String(quietHours.endHourUtc).padStart(2, '0')}:00 UTC). Queued for morning shift digest.
              </div>
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-emerald-300 font-medium">
                    Immediate Dispatch via{' '}
                    <span className="font-mono font-semibold">{simulationVerdict.primaryRule.id}</span> —{' '}
                    {simulationVerdict.primaryRule.name}
                  </div>
                  {simulationVerdict.quietOverrideReason && (
                    <span className="text-[11px] text-amber-300">
                      {simulationVerdict.quietOverrideReason}
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 pt-1">
                  {simulationVerdict.primaryRule.steps.map((step) => (
                    <div
                      key={step.tier}
                      className="p-2.5 rounded-lg bg-slate-900 border border-slate-800"
                    >
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="font-semibold text-slate-100">{step.tier}</span>
                        <span className="font-mono tabular-nums text-cyan-400">
                          T+{step.delayMinutes}m
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-1 leading-snug">
                        {step.channel}
                      </div>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        </div>
      </div>

      {/* Escalation Rules Matrix Table */}
      <div className="rounded-xl bg-slate-900/70 border border-slate-800 overflow-x-auto">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Sliders className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-slate-100">Active Escalation Rules Matrix</h3>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-400">
            {visibleRules.filter((r) => r.enabled).length}/{visibleRules.length} active
          </span>
        </div>

        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] text-slate-400">
              <th className="py-2.5 px-3 font-medium">Rule &amp; Financial Rail</th>
              <th className="py-2.5 px-3 font-medium">Volumetric Trigger</th>
              <th className="py-2.5 px-3 font-medium">Quiet Hours</th>
              <th className="py-2.5 px-3 font-medium">Escalation Cascade</th>
              <th className="py-2.5 px-3 font-medium text-right">Control</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {visibleRules.map((rule) => (
              <tr key={rule.id} className="hover:bg-slate-800/25 transition-colors">
                <td className="py-3.5 px-3">
                  <div className="flex items-center gap-2">
                    <BellRing
                      className={`w-3.5 h-3.5 shrink-0 ${
                        rule.enabled ? 'text-cyan-400' : 'text-slate-600'
                      }`}
                    />
                    <span className="font-medium text-slate-100">{rule.name}</span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5 font-mono">
                    {rule.id} ·{' '}
                    {rule.targetRail === 'ALL_RAILS'
                      ? 'All Financial Rails'
                      : PAYMENT_RAIL_LABELS[rule.targetRail]}{' '}
                    · Min {rule.minSeverity}
                  </div>
                </td>
                <td className="py-3.5 px-3 font-mono tabular-nums">
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      step={5000}
                      min={1000}
                      aria-label={`Volumetric threshold for ${rule.id}`}
                      value={rule.volumetricThresholdHitsPerHr}
                      onChange={(e) =>
                        onUpdateRule({
                          ...rule,
                          volumetricThresholdHitsPerHr: Math.max(1000, Number(e.target.value) || 1000),
                        })
                      }
                      className="w-24 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-[11px] text-slate-100"
                    />
                    <span className="text-slate-400">hits/h</span>
                  </div>
                  <div className="text-[11px] text-slate-500 mt-1">
                    or z-score ≥ +{rule.sigmaThreshold.toFixed(1)}σ
                  </div>
                </td>
                <td className="py-3.5 px-3">
                  <button
                    type="button"
                    onClick={() =>
                      onUpdateRule({ ...rule, overrideQuietHours: !rule.overrideQuietHours })
                    }
                    className={`text-xs font-medium cursor-pointer ${
                      rule.overrideQuietHours ? 'text-amber-300' : 'text-slate-400'
                    }`}
                  >
                    {rule.overrideQuietHours ? 'Always Bypass' : 'Respect Quiet Hours'}
                  </button>
                </td>
                <td className="py-3.5 px-3">
                  <div className="text-[11px] text-slate-300 space-y-0.5">
                    {rule.steps.map((s) => (
                      <div key={s.tier} className="font-mono tabular-nums">
                        <span className="text-cyan-400">T+{s.delayMinutes}m</span> {s.tier} →{' '}
                        <span className="font-sans text-slate-400">{s.channel}</span>
                      </div>
                    ))}
                  </div>
                </td>
                <td className="py-3.5 px-3 text-right">
                  <div className="inline-flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => onUpdateRule({ ...rule, enabled: !rule.enabled })}
                      className={`px-2.5 py-1.5 rounded-md text-[11px] font-medium border transition-colors whitespace-nowrap cursor-pointer ${
                        rule.enabled
                          ? 'border-emerald-600/50 text-emerald-300 hover:bg-emerald-950/50'
                          : 'border-slate-700 text-slate-400 hover:bg-slate-800'
                      }`}
                    >
                      {rule.enabled ? 'Enabled' : 'Paused'}
                    </button>
                    <button
                      type="button"
                      onClick={() => onDeleteRule(rule.id)}
                      aria-label={`Delete escalation rule ${rule.id}`}
                      className="p-1.5 rounded-md border border-slate-700 text-slate-400 hover:text-rose-400 hover:border-rose-500/50 transition-colors cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
