import React, { useState } from 'react';
import { 
  FlaskConical, 
  Play, 
  CheckCircle2, 
  AlertTriangle, 
  ShieldAlert, 
  ShieldCheck, 
  Terminal, 
  RotateCcw, 
  Sparkles, 
  Layers,
  ArrowRight,
  Database,
  Filter,
  Zap,
  Lock
} from 'lucide-react';
import { RuleSimulationResult } from '../types/security';
import { PRESET_SANDBOX_RULES } from '../data/lifecycleAndSandboxData';

interface VirtualSandboxModuleProps {
  onDeployRuleToProduction: (platform: string, rule: string) => void;
  isDeploying: boolean;
}

export const VirtualSandboxModule: React.FC<VirtualSandboxModuleProps> = ({
  onDeployRuleToProduction,
  isDeploying,
}) => {
  const [selectedPlatform, setSelectedPlatform] = useState<string>('OpenBSD PF');
  const [candidateRule, setCandidateRule] = useState<string>(
    'block in quick on egress proto tcp from 10.200.0.0/16 to any port { 80, 443, 5432 }'
  );
  const [telemetryWindow, setTelemetryWindow] = useState<string>('24h');
  const [isSimulating, setIsSimulating] = useState<boolean>(false);
  const [simulationResult, setSimulationResult] = useState<RuleSimulationResult | null>(null);
  const [deployNotice, setDeployNotice] = useState<string | null>(null);

  const handleRunSimulation = () => {
    setIsSimulating(true);

    setTimeout(() => {
      // Analyze the candidate rule logic for realistic simulation output
      const isBroadSubnet = candidateRule.includes('10.200.0.0/16') || candidateRule.includes('5432');
      const isModbusLockout = candidateRule.includes('modbus') || candidateRule.includes('502');
      const isShadowed = candidateRule.includes('accept') || candidateRule.includes('pass in');

      if (isBroadSubnet) {
        setSimulationResult({
          id: 'SIM-' + Math.floor(1000 + Math.random() * 9000),
          candidateRule,
          targetPlatform: selectedPlatform,
          evaluatedFlowsCount: 50000,
          threatsNeutralizedCount: 890,
          falsePositivesCount: 14,
          safetyScore: 28,
          verdict: 'HIGH_RISK_REGRESSION',
          impactedServices: [
            {
              service: 'PostgreSQL Core Cluster (db-primary.corp:5432)',
              flow: '10.200.4.19:49102 ➔ 10.200.2.14:5432 (TCP)',
              impactType: 'CRITICAL_OUTAGE',
              reason: 'Rule matches internal database replica synchronization traffic; would drop active replication state.',
            },
            {
              service: 'Corporate HTTPS Ingress Gateway (api.internal.corp)',
              flow: '10.200.0.15:51200 ➔ 10.200.0.50:443 (TLS)',
              impactType: 'FALSE_POSITIVE',
              reason: 'Internal authorized microservice communication blocked by wide /16 CIDR mask.',
            },
          ],
          suggestedTuning: 'table <bruteforce> persist\nblock in quick on egress from <bruteforce> to any port { 80, 443 } # Excludes 10.200.2.14:5432 and internal DB VLAN',
        });
      } else if (isModbusLockout) {
        setSimulationResult({
          id: 'SIM-' + Math.floor(1000 + Math.random() * 9000),
          candidateRule,
          targetPlatform: selectedPlatform,
          evaluatedFlowsCount: 50000,
          threatsNeutralizedCount: 142,
          falsePositivesCount: 6,
          safetyScore: 45,
          verdict: 'WARNING_SERVICE_IMPACT',
          impactedServices: [
            {
              service: 'SCADA Plant Operator HMI (Ignition Workstation 02)',
              flow: '10.100.2.15 ➔ 10.100.1.10:502 (Modbus TCP FC05)',
              impactType: 'CRITICAL_OUTAGE',
              reason: 'Operator valve modulation command blocked; would trip turbine boiler safety shutdown.',
            },
          ],
          suggestedTuning: 'allow tcp from 10.100.2.15 to 10.100.1.10 port 502 modbus-fc { 01, 02, 03, 04, 05, 06 }\ndrop tcp from any to 10.100.1.10 port 502 modbus-fc { 05, 06, 15, 16 }',
        });
      } else if (isShadowed) {
        setSimulationResult({
          id: 'SIM-' + Math.floor(1000 + Math.random() * 9000),
          candidateRule,
          targetPlatform: selectedPlatform,
          evaluatedFlowsCount: 50000,
          threatsNeutralizedCount: 0,
          falsePositivesCount: 0,
          safetyScore: 70,
          verdict: 'SHADOWED_RULE',
          impactedServices: [],
          ruleShadowingAlert: 'Rule is shadowed by existing rule #14: "block in quick log from <bruteforce>". Packets will be discarded by prior verdict before this rule evaluates.',
          suggestedTuning: 'Reposition rule above priority hook or utilize eBPF XDP kernel bypass filter.',
        });
      } else {
        setSimulationResult({
          id: 'SIM-' + Math.floor(1000 + Math.random() * 9000),
          candidateRule,
          targetPlatform: selectedPlatform,
          evaluatedFlowsCount: 50000,
          threatsNeutralizedCount: 1420,
          falsePositivesCount: 0,
          safetyScore: 99,
          verdict: 'SAFE_TO_DEPLOY',
          impactedServices: [],
        });
      }

      setIsSimulating(false);
    }, 850);
  };

  const handleSelectPreset = (preset: typeof PRESET_SANDBOX_RULES[0]) => {
    setSelectedPlatform(preset.platform);
    setCandidateRule(preset.ruleSyntax);
    setSimulationResult(null);
  };

  const handleAutoTuneRule = () => {
    if (simulationResult?.suggestedTuning) {
      setCandidateRule(simulationResult.suggestedTuning);
      setSimulationResult(null);
      setDeployNotice('Rule auto-tuned with intelligent exception clauses. Click "Simulate Against Telemetry" to verify zero regression.');
      setTimeout(() => setDeployNotice(null), 4000);
    }
  };

  const handleDeploy = () => {
    onDeployRuleToProduction(selectedPlatform, candidateRule);
    setDeployNotice(`Rule successfully deployed to production on ${selectedPlatform}! Policy table active.`);
    setTimeout(() => setDeployNotice(null), 4000);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <FlaskConical className="w-5 h-5 text-cyan-400" />
            Virtual Sandbox — Firewall Rule Pre-Flight Simulation
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Simulate candidate firewall rules against recorded production telemetry flows before deployment to detect connectivity breaks
          </p>
        </div>

        <div className="flex items-center gap-2">
          {deployNotice && (
            <div className="px-3 py-1 bg-emerald-950 border border-emerald-800 text-emerald-300 text-xs rounded-lg flex items-center gap-1.5 font-mono">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
              <span>{deployNotice}</span>
            </div>
          )}
        </div>
      </div>

      {/* Preset Candidate Scenarios Bar */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
        <span className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
          <Layers className="w-3.5 h-3.5 text-cyan-400" />
          Load Pre-Engineered Sandbox Test Rules:
        </span>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          {PRESET_SANDBOX_RULES.map((preset, idx) => (
            <button
              key={idx}
              type="button"
              onClick={() => handleSelectPreset(preset)}
              className="text-left p-2.5 rounded-lg bg-slate-950 hover:bg-slate-850 border border-slate-800 hover:border-slate-700 transition-colors space-y-1"
            >
              <div className="flex items-center justify-between text-[10px] font-mono">
                <span className="text-cyan-400 font-bold">{preset.platform}</span>
                <span className="text-slate-500">Preset #{idx + 1}</span>
              </div>
              <div className="text-xs font-bold text-slate-200 line-clamp-1">{preset.title}</div>
              <div className="text-[11px] text-slate-400 line-clamp-2 leading-tight font-sans">
                {preset.description}
              </div>
            </button>
          ))}
        </div>
      </div>

      {/* Main Sandbox Editor & Simulation Results Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Column: Rule Editor & Target Platform Settings */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <span className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-cyan-400" />
              Candidate Firewall Rule Specification
            </span>
            <span className="text-[11px] font-mono text-slate-400">Offline Staging</span>
          </div>

          {/* Platform and Telemetry Window selection */}
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div>
              <label className="text-slate-400 block mb-1 font-medium">Target Firewall Engine:</label>
              <select
                value={selectedPlatform}
                onChange={(e) => setSelectedPlatform(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500/60"
              >
                <option value="OpenBSD PF">OpenBSD PF (pf.conf)</option>
                <option value="FreeBSD IPFW">FreeBSD IPFW & Dummynet</option>
                <option value="Linux nftables">Linux nftables & eBPF</option>
                <option value="Palo Alto PAN-OS">Palo Alto PAN-OS Security Policy</option>
                <option value="Hirschmann Tofino OT">Hirschmann Tofino OT / SCADA</option>
              </select>
            </div>

            <div>
              <label className="text-slate-400 block mb-1 font-medium">Historical Flow Dataset:</label>
              <select
                value={telemetryWindow}
                onChange={(e) => setTelemetryWindow(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500/60"
              >
                <option value="1h">Past 1 Hour (8,500 flows)</option>
                <option value="24h">Past 24 Hours (50,000 flows)</option>
                <option value="7d">Past 7 Days (320,000 flows)</option>
              </select>
            </div>
          </div>

          {/* Rule Syntax Textarea */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <label className="text-slate-300 font-medium">Rule Syntax / Directive:</label>
              <span className="text-[11px] font-mono text-slate-500">Production Syntax</span>
            </div>
            <textarea
              rows={4}
              value={candidateRule}
              onChange={(e) => setCandidateRule(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3 text-xs font-mono text-cyan-300 focus:outline-none focus:border-cyan-500/60 leading-relaxed"
              placeholder="e.g. block in quick on egress proto tcp from 198.51.100.187 to any"
            />
          </div>

          <button
            type="button"
            onClick={handleRunSimulation}
            disabled={isSimulating}
            className="w-full py-2.5 px-4 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 active:bg-cyan-500 rounded-lg shadow-sm transition-colors flex items-center justify-center gap-2 disabled:opacity-50"
          >
            <Play className={`w-3.5 h-3.5 ${isSimulating ? 'animate-spin' : ''}`} />
            {isSimulating ? 'Replaying Historical Telemetry...' : 'Simulate Against 50,000 Historical Flows'}
          </button>
        </div>

        {/* Right Column: Simulation Verdict & Regression Impact Output */}
        <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <div>
              <span className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                <Database className="w-3.5 h-3.5 text-cyan-400" />
                Pre-Flight Telemetry Regression Evaluation
              </span>
              <p className="text-xs text-slate-400 mt-0.5">Verification against business-critical services & legitimate flows</p>
            </div>

            {simulationResult && (
              <span className="text-xs font-mono text-slate-400">
                Audit ID: <strong className="text-slate-200">{simulationResult.id}</strong>
              </span>
            )}
          </div>

          {simulationResult ? (
            <div className="space-y-4">
              {/* Verdict Banner */}
              <div className={`p-4 rounded-xl border flex items-start justify-between gap-3 ${
                simulationResult.verdict === 'SAFE_TO_DEPLOY'
                  ? 'bg-emerald-950/40 border-emerald-800 text-emerald-300'
                  : simulationResult.verdict === 'HIGH_RISK_REGRESSION'
                    ? 'bg-red-950/40 border-red-800 text-red-300'
                    : 'bg-amber-950/40 border-amber-800 text-amber-300'
              }`}>
                <div className="flex items-start gap-3">
                  {simulationResult.verdict === 'SAFE_TO_DEPLOY' ? (
                    <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
                  ) : (
                    <ShieldAlert className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
                  )}
                  <div>
                    <h3 className="text-sm font-bold tracking-tight">
                      {simulationResult.verdict === 'SAFE_TO_DEPLOY' && 'VERDICT: SAFE TO DEPLOY — ZERO REGRESSION'}
                      {simulationResult.verdict === 'HIGH_RISK_REGRESSION' && 'VERDICT: HIGH RISK — CONNECTIVITY BREAK DETECTED'}
                      {simulationResult.verdict === 'WARNING_SERVICE_IMPACT' && 'VERDICT: WARNING — SCADA / INDUSTRIAL IMPACT'}
                      {simulationResult.verdict === 'SHADOWED_RULE' && 'VERDICT: INEFFECTIVE — RULE SHADOWED BY PRIOR POLICY'}
                    </h3>
                    <p className="text-xs text-slate-300 mt-1 leading-relaxed">
                      {simulationResult.verdict === 'SAFE_TO_DEPLOY' && 'Evaluated 50,000 historical flows. The candidate rule blocks 1,420 malicious connections with 0 false-positive drops on legitimate services.'}
                      {simulationResult.verdict === 'HIGH_RISK_REGRESSION' && 'Deploying this rule would sever legitimate business connections, including internal database replication and payment API traffic.'}
                      {simulationResult.verdict === 'WARNING_SERVICE_IMPACT' && 'Candidate rule severs Modbus TCP write operations required by plant SCADA operator consoles to modulate steam turbines.'}
                      {simulationResult.verdict === 'SHADOWED_RULE' && simulationResult.ruleShadowingAlert}
                    </p>
                  </div>
                </div>

                <div className="text-right shrink-0 font-mono">
                  <span className="text-[10px] text-slate-400 block">Safety Score</span>
                  <span className={`text-xl font-bold tabular-nums ${
                    simulationResult.safetyScore > 80 ? 'text-emerald-400' : simulationResult.safetyScore > 40 ? 'text-amber-400' : 'text-red-400'
                  }`}>
                    {simulationResult.safetyScore}/100
                  </span>
                </div>
              </div>

              {/* Numerical Metrics Strip */}
              <div className="grid grid-cols-3 gap-3 font-mono text-xs">
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <span className="text-[10px] text-slate-400 block">Flows Evaluated</span>
                  <span className="text-slate-200 font-bold text-sm mt-0.5 tabular-nums">
                    {simulationResult.evaluatedFlowsCount.toLocaleString()} pkts
                  </span>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <span className="text-[10px] text-slate-400 block">Threats Dropped</span>
                  <span className="text-emerald-400 font-bold text-sm mt-0.5 tabular-nums">
                    {simulationResult.threatsNeutralizedCount.toLocaleString()} attacks
                  </span>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <span className="text-[10px] text-slate-400 block">Broken Connections</span>
                  <span className={`font-bold text-sm mt-0.5 tabular-nums ${
                    simulationResult.falsePositivesCount > 0 ? 'text-red-400' : 'text-slate-300'
                  }`}>
                    {simulationResult.falsePositivesCount} false drops
                  </span>
                </div>
              </div>

              {/* Broken Services List */}
              {simulationResult.impactedServices.length > 0 && (
                <div className="space-y-2 pt-1">
                  <span className="text-xs font-semibold text-red-400 flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5" />
                    Detected Connectivity Breaks (Services Impacted):
                  </span>
                  <div className="space-y-2 font-mono text-xs">
                    {simulationResult.impactedServices.map((impact, idx) => (
                      <div key={idx} className="bg-slate-950 border border-red-900/60 rounded-lg p-3 space-y-1">
                        <div className="flex items-center justify-between">
                          <span className="text-slate-100 font-bold">{impact.service}</span>
                          <span className="text-[10px] uppercase font-bold text-red-400 px-1.5 py-0.2 rounded bg-red-950">
                            {impact.impactType}
                          </span>
                        </div>
                        <div className="text-slate-400 text-[11px]">{impact.flow}</div>
                        <div className="text-slate-300 font-sans text-xs pt-1">{impact.reason}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Auto-Tuning Recommendation */}
              {simulationResult.suggestedTuning && (
                <div className="bg-cyan-950/40 border border-cyan-800/80 rounded-lg p-3.5 space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-bold text-cyan-300 flex items-center gap-1.5">
                      <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
                      AI Recommended Rule Refinement (Excludes False Positives)
                    </span>
                    <button
                      type="button"
                      onClick={handleAutoTuneRule}
                      className="px-2.5 py-1 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded shadow-sm transition-colors"
                    >
                      Apply Auto-Tuning
                    </button>
                  </div>
                  <pre className="text-xs font-mono text-cyan-300 bg-slate-950 p-2.5 rounded overflow-x-auto">
                    {simulationResult.suggestedTuning}
                  </pre>
                </div>
              )}

              {/* Deploy Action Controls */}
              <div className="pt-2 flex items-center justify-between border-t border-slate-800">
                <span className="text-xs text-slate-400">
                  {simulationResult.verdict === 'SAFE_TO_DEPLOY' ? (
                    <span className="text-emerald-400 font-medium">Ready for production deployment.</span>
                  ) : (
                    <span className="text-amber-400 font-medium">Warning: deployment will cause outages without auto-tuning.</span>
                  )}
                </span>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleDeploy}
                    disabled={isDeploying}
                    className={`px-4 py-2 text-xs font-semibold rounded-lg shadow-sm transition-colors flex items-center gap-1.5 ${
                      simulationResult.verdict === 'SAFE_TO_DEPLOY'
                        ? 'bg-emerald-500 hover:bg-emerald-400 text-slate-950'
                        : 'bg-red-600 hover:bg-red-500 text-white'
                    }`}
                  >
                    <Lock className="w-3.5 h-3.5" />
                    {simulationResult.verdict === 'SAFE_TO_DEPLOY' ? 'Deploy to Production' : 'Override & Deploy to Production'}
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <div className="p-12 text-center text-slate-500 space-y-3">
              <FlaskConical className="w-10 h-10 text-slate-700 mx-auto" />
              <div className="text-xs text-slate-400 font-medium">No simulation active.</div>
              <p className="text-xs text-slate-500 max-w-sm mx-auto">
                Select a candidate rule and click "Simulate Against 50,000 Historical Flows" to verify potential regression or connectivity breaks before committing to live firewalls.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
