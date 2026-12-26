import React, { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  Play,
  ShieldCheck,
  Timer,
} from 'lucide-react';
import {
  deterministicSha256Hex,
  INSTITUTION_SCOPE_LABELS,
  type FinancialInstitutionScope,
} from '../../data/centralBankOpsData';
import {
  computeStressDrillOutcome,
  SECTOR_STRESS_SCENARIOS,
} from '../../data/enterpriseFinancialResilienceData';

interface CrossSectorStressTestPanelProps {
  institutionScope: FinancialInstitutionScope;
  onRecordStressDrillAudit: (payload: {
    scenarioId: string;
    title: string;
    achievedRtoHours: number;
    meetsStatutoryMtd: boolean;
    frameworkRef: string;
  }) => void;
}

export const CrossSectorStressTestPanel: React.FC<CrossSectorStressTestPanelProps> = ({
  institutionScope,
  onRecordStressDrillAudit,
}) => {
  const visibleScenarios = useMemo(() => {
    if (institutionScope === 'ALL') return SECTOR_STRESS_SCENARIOS;
    const filtered = SECTOR_STRESS_SCENARIOS.filter((s) => s.sector === institutionScope);
    return filtered.length > 0 ? filtered : SECTOR_STRESS_SCENARIOS;
  }, [institutionScope]);

  const [selectedScenarioId, setSelectedScenarioId] = useState<string>(
    SECTOR_STRESS_SCENARIOS[0].id
  );
  const [pqcHsmIsolation, setPqcHsmIsolation] = useState(true);
  const [cleanRoomWormCutover, setCleanRoomWormCutover] = useState(true);
  const [fleetAutoQuarantine, setFleetAutoQuarantine] = useState(true);
  const [lastRunUtc, setLastRunUtc] = useState<string | null>(null);
  const [drillNotice, setDrillNotice] = useState<string | null>(null);

  const activeScenario = useMemo(
    () =>
      visibleScenarios.find((s) => s.id === selectedScenarioId) || visibleScenarios[0],
    [visibleScenarios, selectedScenarioId]
  );

  const outcome = useMemo(
    () =>
      computeStressDrillOutcome(activeScenario, {
        pqcHsmIsolation,
        cleanRoomWormCutover,
        fleetAutoQuarantine,
      }),
    [activeScenario, pqcHsmIsolation, cleanRoomWormCutover, fleetAutoQuarantine]
  );

  const handleRunStressDrill = () => {
    const stamp = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    setLastRunUtc(stamp);
    onRecordStressDrillAudit({
      scenarioId: activeScenario.id,
      title: activeScenario.title,
      achievedRtoHours: outcome.achievedRtoHours,
      meetsStatutoryMtd: outcome.meetsStatutoryMtd,
      frameworkRef: activeScenario.frameworkRef,
    });
    setDrillNotice(
      `Executed ${activeScenario.id} stress drill at ${stamp}: Achieved ${outcome.achievedRtoHours}h RTO vs. ${activeScenario.statutoryMtdHours}h MTD (${outcome.meetsStatutoryMtd ? 'PASS' : 'BREACH'}) · $${outcome.estimatedLossPreventedUsdM}M impact avoided.`
    );
  };

  const handleExportAttestation = () => {
    const generatedAtUtc = new Date().toISOString();
    const payload = {
      schema: 'AEGISCORE_CROSS_SECTOR_STRESS_TEST_ATTESTATION_V1',
      generatedAtUtc,
      lastDrillExecutedUtc: lastRunUtc ?? generatedAtUtc,
      scenario: activeScenario,
      activeControls: {
        pqcHsmIsolation,
        cleanRoomWormCutover,
        fleetAutoQuarantine,
      },
      simulationOutcome: outcome,
    };
    const sha256Seal = deterministicSha256Hex(JSON.stringify(payload));
    const blob = new Blob(
      [JSON.stringify({ ...payload, sha256Seal }, null, 2)],
      { type: 'application/json;charset=utf-8' }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-stress-test-${activeScenario.id.toLowerCase()}-${generatedAtUtc.slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setDrillNotice(
      `Exported SHA-256 signed Supervisory Stress-Test Attestation for ${activeScenario.id} (${sha256Seal.slice(0, 14)}…).`
    );
  };

  return (
    <div className="space-y-5" data-testid="cross-sector-stress-test-panel">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="space-y-1 max-w-3xl">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
            <Activity className="w-4 h-4 shrink-0" />
            <span>TIBER-EU · CBEST · BIS CPMI-IOSCO · EIOPA Solvency II · SEC Reg SCI · MNC ERP</span>
          </div>
          <h2 className="text-lg font-bold text-slate-100">
            Cross-Sector Cyber Resilience Stress Testing &amp; Systemic Contagion Simulator
          </h2>
          <p className="text-xs text-slate-400 leading-relaxed">
            Simulates severe-but-plausible cyber disruption scenarios across Central Banks, Commercial Banks, Insurance Carriers, Multinational Corporations, and CCPs to prove compliance with statutory 2-hour to 12-hour Maximum Tolerable Downtime (MTD) limits.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleRunStressDrill}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-mono font-bold cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Execute Live Stress Drill</span>
          </button>
          <button
            type="button"
            onClick={handleExportAttestation}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Signed Attestation (.json)</span>
          </button>
        </div>
      </div>

      {drillNotice && (
        <div className="px-3.5 py-2 rounded-lg bg-emerald-950/30 border border-emerald-800/70 text-xs font-mono text-emerald-200 flex items-center justify-between gap-2">
          <span>{drillNotice}</span>
          <button
            type="button"
            onClick={() => setDrillNotice(null)}
            className="text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Scenario Selector Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-2.5">
        {visibleScenarios.map((scen) => {
          const active = scen.id === activeScenario.id;
          return (
            <button
              key={scen.id}
              type="button"
              onClick={() => setSelectedScenarioId(scen.id)}
              className={`p-3 rounded-xl border text-left transition-colors cursor-pointer space-y-1.5 ${
                active
                  ? 'bg-cyan-950/40 border-cyan-500'
                  : 'bg-slate-950 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-1 text-[10px] font-mono">
                <span className="text-cyan-300 font-semibold">
                  {INSTITUTION_SCOPE_LABELS[scen.sector]}
                </span>
                <span className="text-slate-500">MTD {scen.statutoryMtdHours}h</span>
              </div>
              <div className="text-xs font-bold text-slate-100 leading-snug">
                {scen.title}
              </div>
              <div className="text-[10px] font-mono text-slate-400 truncate">
                {scen.frameworkRef}
              </div>
            </button>
          );
        })}
      </div>

      {/* Active Stress Scenario Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Left: Defensive Posture Toggles + Scenario Brief */}
        <div className="lg:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4">
          <div className="space-y-1">
            <div className="text-[11px] font-mono text-cyan-300 font-semibold">
              {activeScenario.id} · {activeScenario.frameworkRef}
            </div>
            <h3 className="text-sm font-bold text-slate-100">{activeScenario.title}</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              {activeScenario.attackVector}
            </p>
          </div>

          <div className="space-y-2 pt-2 border-t border-slate-800">
            <div className="text-[11px] font-mono text-slate-400 font-semibold">
              Toggle Active AegisCore Defensive Countermeasures
            </div>

            <label className="flex items-start gap-2.5 p-2.5 rounded-lg bg-slate-900/70 border border-slate-800 cursor-pointer">
              <input
                type="checkbox"
                checked={fleetAutoQuarantine}
                onChange={(e) => setFleetAutoQuarantine(e.target.checked)}
                className="mt-0.5 accent-cyan-400"
              />
              <div className="text-xs">
                <div className="font-semibold text-slate-100">
                  15,000+ Fleet Auto-Quarantine (&lt;850ms Fan-Out)
                </div>
                <div className="text-[11px] text-slate-400">
                  Isolates compromised tenant VRF &amp; broadcasts PF/XDP/BGP FlowSpec drops globally
                </div>
              </div>
            </label>

            <label className="flex items-start gap-2.5 p-2.5 rounded-lg bg-slate-900/70 border border-slate-800 cursor-pointer">
              <input
                type="checkbox"
                checked={cleanRoomWormCutover}
                onChange={(e) => setCleanRoomWormCutover(e.target.checked)}
                className="mt-0.5 accent-cyan-400"
              />
              <div className="text-xs">
                <div className="font-semibold text-slate-100">
                  ANSSI 3-2-1-1-0 Clean-Room &amp; SecNumCloud WORM Cutover
                </div>
                <div className="text-[11px] text-slate-400">
                  Promotes verified immutable ledger, actuarial reserve, or SAP HANA snapshot
                </div>
              </div>
            </label>

            <label className="flex items-start gap-2.5 p-2.5 rounded-lg bg-slate-900/70 border border-slate-800 cursor-pointer">
              <input
                type="checkbox"
                checked={pqcHsmIsolation}
                onChange={(e) => setPqcHsmIsolation(e.target.checked)}
                className="mt-0.5 accent-cyan-400"
              />
              <div className="text-xs">
                <div className="font-semibold text-slate-100">
                  FIPS 140-3 HSM Dual-Custody Signing &amp; PQC Tunnel Lock
                </div>
                <div className="text-[11px] text-slate-400">
                  Prevents fraudulent payment signing, model tampering, and lateral key theft
                </div>
              </div>
            </label>
          </div>
        </div>

        {/* Right: Simulated Outcomes & Supervisory Playbook */}
        <div className="lg:col-span-7 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 font-mono">
            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
              <div className="text-[10px] text-slate-400">Achieved RTO vs. MTD</div>
              <div
                className={`text-lg font-bold tabular-nums mt-0.5 ${
                  outcome.meetsStatutoryMtd ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {outcome.achievedRtoHours}h / {activeScenario.statutoryMtdHours}h
              </div>
              <div className="text-[10px] text-slate-400">
                -{outcome.rtoReductionPct}% vs {activeScenario.baselineRtoHours}h baseline
              </div>
            </div>

            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
              <div className="text-[10px] text-slate-400">Statutory MTD Verdict</div>
              <div
                className={`text-sm font-bold mt-1 inline-flex items-center gap-1 ${
                  outcome.meetsStatutoryMtd ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {outcome.meetsStatutoryMtd ? (
                  <>
                    <CheckCircle2 className="w-4 h-4" />
                    <span>PASS</span>
                  </>
                ) : (
                  <>
                    <AlertTriangle className="w-4 h-4" />
                    <span>MTD BREACH</span>
                  </>
                )}
              </div>
              <div className="text-[10px] text-slate-500 mt-0.5">Supervisory SLA check</div>
            </div>

            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
              <div className="text-[10px] text-slate-400">Capital / Loss Avoided</div>
              <div className="text-lg font-bold text-cyan-300 tabular-nums mt-0.5">
                ${outcome.estimatedLossPreventedUsdM}M
              </div>
              <div className="text-[10px] text-slate-400">
                Residual: ${outcome.residualImpactUsdM}M
              </div>
            </div>

            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
              <div className="text-[10px] text-slate-400">Contagion Contained</div>
              <div className="text-lg font-bold text-emerald-300 tabular-nums mt-0.5">
                {outcome.contagionContainmentPct}%
              </div>
              <div className="text-[10px] text-slate-400 tabular-nums">
                {outcome.nodesProtected.toLocaleString()} nodes shielded
              </div>
            </div>
          </div>

          <div className="rounded-lg bg-slate-900/60 border border-slate-800 p-3 space-y-1.5 text-xs">
            <div className="flex items-center gap-1.5 font-mono text-[11px] text-amber-300 font-semibold">
              <Timer className="w-3.5 h-3.5" />
              <span>Mandatory Statutory Reporting Clocks</span>
            </div>
            <div className="text-slate-200">{activeScenario.reportingClockSummary}</div>
            <div className="text-[11px] font-mono text-slate-400">
              Stakeholders: {activeScenario.keyRegulatoryStakeholders.join(' · ')}
            </div>
          </div>

          <div className="space-y-1.5 text-xs">
            <div className="flex items-center gap-1.5 font-mono text-[11px] text-emerald-400 font-semibold">
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Automated Containment &amp; Clean-Room Execution Playbook</span>
            </div>
            <ol className="space-y-1.5 text-slate-300 list-decimal pl-5">
              {activeScenario.recommendedContainmentSteps.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ol>
          </div>
        </div>
      </div>
    </div>
  );
};
