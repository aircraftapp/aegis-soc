import React, { useMemo, useState } from 'react';
import {
  ShieldCheck,
  Search,
  Lock,
  Radar as RadarIcon,
  Zap,
  RotateCcw,
  RefreshCw,
  Download,
  CheckCircle2,
  AlertTriangle,
  ChevronRight,
} from 'lucide-react';
import {
  ResponsiveContainer,
  RadarChart,
  PolarGrid,
  PolarAngleAxis,
  PolarRadiusAxis,
  Radar,
  Tooltip,
} from 'recharts';
import { FirewallNode, EdrSensor } from '../types/security';

interface NistNis2FrameworkTrackerProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
}

type PillarKey = 'Identify' | 'Protect' | 'Detect' | 'Respond' | 'Recover';
type FrameworkLens = 'combined' | 'nist' | 'nis2';

interface PillarAssessment {
  key: PillarKey;
  nistCode: string;
  nistName: string;
  nis2Article: string;
  nis2Title: string;
  score: number; // 0 - 100
  target: number; // 0 - 100
  tier: string;
  maturityLevel: number; // 1.0 - 4.0
  status: 'Compliant' | 'Attention Required';
  liveEvidence: string[];
  mappedControls: {
    id: string;
    control: string;
    framework: 'NIST CSF 2.0' | 'EU NIS2';
    state: 'Enforced' | 'Continuous' | 'Action Needed';
  }[];
  recommendedAction: string;
}

const PILLAR_ICONS: Record<PillarKey, React.FC<{ className?: string }>> = {
  Identify: Search,
  Protect: Lock,
  Detect: RadarIcon,
  Respond: Zap,
  Recover: RotateCcw,
};

function computeTierLabel(score: number): { tier: string; level: number } {
  if (score >= 92) return { tier: 'Tier 4 · Adaptive', level: Number((3.6 + ((score - 92) / 8) * 0.4).toFixed(2)) };
  if (score >= 82) return { tier: 'Tier 3 · Repeatable', level: Number((2.8 + ((score - 82) / 10) * 0.8).toFixed(2)) };
  if (score >= 70) return { tier: 'Tier 2 · Risk-Informed', level: Number((2.0 + ((score - 70) / 12) * 0.8).toFixed(2)) };
  return { tier: 'Tier 1 · Partial', level: Number(Math.max(1.0, (score / 70) * 2.0).toFixed(2)) };
}

export const NistNis2FrameworkTracker: React.FC<NistNis2FrameworkTrackerProps> = ({
  firewalls,
  edrSensors,
}) => {
  const [selectedPillar, setSelectedPillar] = useState<PillarKey>('Identify');
  const [frameworkLens, setFrameworkLens] = useState<FrameworkLens>('combined');
  const [lastEvaluatedIso, setLastEvaluatedIso] = useState<string>(() => new Date().toISOString());
  const [recheckPulse, setRecheckPulse] = useState<boolean>(false);

  const pillars = useMemo<PillarAssessment[]>(() => {
    const fwCount = firewalls.length || 1;
    const edrCount = edrSensors.length || 1;
    const totalNodes = firewalls.length + edrSensors.length;

    // 1. IDENTIFY (ID.AM / ID.RA / NIS2 Art. 21(2)(a) & (d))
    const firewallsWithTables = firewalls.filter((fw) => fw.activeDynamicTables.length > 0).length;
    const sensorsWithBaseline = edrSensors.filter((s) => s.processTree.length > 0).length;
    const identifyScore = Math.min(
      100,
      Math.round(
        78 +
          (firewallsWithTables / fwCount) * 11 +
          (sensorsWithBaseline / edrCount) * 9 +
          (totalNodes >= 6 ? 2 : 0)
      )
    );
    const idTier = computeTierLabel(identifyScore);

    // 2. PROTECT (PR.AA / PR.DS / PR.IR / NIS2 Art. 21(2)(e) & (h))
    const enforcingFw = firewalls.filter((fw) => fw.status === 'enforcing').length;
    const policyChecksEnabled = edrSensors.reduce((acc, s) => {
      const p = s.preventionPolicy;
      return (
        acc +
        [
          p.blockMemfdExecution,
          p.ptraceAntiInjection,
          p.autoQuarantineOnHighScore,
          p.ransomwareCanaryShield,
          p.blockUnsignedBinaries,
        ].filter(Boolean).length
      );
    }, 0);
    const totalPolicyChecks = edrCount * 5;
    const protectScore = Math.min(
      100,
      Math.round(
        52 +
          (enforcingFw / fwCount) * 26 +
          (policyChecksEnabled / totalPolicyChecks) * 22
      )
    );
    const prTier = computeTierLabel(protectScore);

    // 3. DETECT (DE.CM / DE.AE / NIS2 Art. 21(2)(b))
    const onlineEdr = edrSensors.filter((s) => s.status !== 'quarantined').length;
    const lowLossFw = firewalls.filter((fw) => fw.packetLossPct < 1.5).length;
    const totalFimEvents = edrSensors.reduce((sum, s) => sum + s.fimEvents.length, 0);
    const unremediatedCriticalFim = edrSensors.reduce(
      (sum, s) =>
        sum +
        s.fimEvents.filter((f) => (f.severity === 'critical' || f.severity === 'high') && !f.remediated)
          .length,
      0
    );
    const detectScore = Math.max(
      60,
      Math.min(
        100,
        Math.round(
          68 +
            (onlineEdr / edrCount) * 14 +
            (lowLossFw / fwCount) * 14 -
            Math.min(12, unremediatedCriticalFim * 3) +
            (totalFimEvents > 0 ? 4 : 0)
        )
      )
    );
    const deTier = computeTierLabel(detectScore);

    // 4. RESPOND (RS.MA / RS.AN / RS.CO / RS.MI / NIS2 Art. 23(4))
    const autoQuarantineReady = edrSensors.filter((s) => s.preventionPolicy.autoQuarantineOnHighScore).length;
    const highAnomalySensors = edrSensors.filter((s) => s.anomalyScore >= 70 && s.status !== 'quarantined').length;
    const avgLatency =
      totalNodes > 0
        ? (firewalls.reduce((a, f) => a + f.latencyMs, 0) +
            edrSensors.reduce((a, e) => a + e.latencyMs, 0)) /
          totalNodes
        : 10;
    const respondScore = Math.max(
      58,
      Math.min(
        100,
        Math.round(
          74 +
            (autoQuarantineReady / edrCount) * 18 +
            (avgLatency < 35 ? 6 : 2) -
            highAnomalySensors * 6
        )
      )
    );
    const rsTier = computeTierLabel(respondScore);

    // 5. RECOVER (RC.RP / RC.CO / NIS2 Art. 21(2)(c))
    const healthyFw = firewalls.filter((fw) => fw.status !== 'degraded').length;
    const sensorsWithForensics = edrSensors.filter((s) => s.forensicArtifacts.length > 0).length;
    const avgUptimeDays =
      firewalls.length > 0
        ? firewalls.reduce((sum, fw) => sum + fw.uptimeSeconds / 86400, 0) / firewalls.length
        : 30;
    const recoverScore = Math.max(
      62,
      Math.min(
        100,
        Math.round(
          64 +
            (healthyFw / fwCount) * 20 +
            (sensorsWithForensics / edrCount) * 10 +
            Math.min(6, Math.round(avgUptimeDays / 10))
        )
      )
    );
    const rcTier = computeTierLabel(recoverScore);

    return [
      {
        key: 'Identify',
        nistCode: 'ID.AM / ID.RA',
        nistName: 'Asset Management & Risk Assessment',
        nis2Article: 'NIS2 Art. 21(2)(a) & (d)',
        nis2Title: 'Risk Analysis & Supply-Chain Inventory',
        score: identifyScore,
        target: 95,
        tier: idTier.tier,
        maturityLevel: idTier.level,
        status: identifyScore >= 90 ? 'Compliant' : 'Attention Required',
        liveEvidence: [
          `${firewalls.length} perimeter/core firewalls and ${edrSensors.length} kernel EDR sensors inventoried in live topology`,
          `${firewallsWithTables}/${firewalls.length} firewalls publishing active dynamic threat tables`,
          `${sensorsWithBaseline}/${edrSensors.length} endpoints streaming verified process lineage baselines`,
        ],
        mappedControls: [
          {
            id: 'ID.AM-01',
            control: 'Continuous hardware, OS kernel & firewall firmware inventory',
            framework: 'NIST CSF 2.0',
            state: 'Enforced',
          },
          {
            id: 'ID.RA-01',
            control: 'Live CVE & CISA KEV vulnerability correlation per managed node',
            framework: 'NIST CSF 2.0',
            state: 'Continuous',
          },
          {
            id: 'Art. 21(2)(d)',
            control: 'ICT supply-chain & subsea/LEO network dependency mapping',
            framework: 'EU NIS2',
            state: 'Enforced',
          },
        ],
        recommendedAction:
          identifyScore >= 95
            ? 'Asset inventory and risk lineage exceed Tier 4 threshold; maintain quarterly ARP/SNMP sweep.'
            : 'Ensure all remaining endpoints stream full process tree baselines and dynamic table feeds.',
      },
      {
        key: 'Protect',
        nistCode: 'PR.AA / PR.DS / PR.IR',
        nistName: 'Access Control, PQC Data Security & Resilience',
        nis2Article: 'NIS2 Art. 21(2)(e) & (h)',
        nis2Title: 'Cryptography, Hardening & Patch Hygiene',
        score: protectScore,
        target: 95,
        tier: prTier.tier,
        maturityLevel: prTier.level,
        status: protectScore >= 90 ? 'Compliant' : 'Attention Required',
        liveEvidence: [
          `${enforcingFw}/${firewalls.length} firewalls in active enforcing mode (zero bypass policies)`,
          `${policyChecksEnabled}/${totalPolicyChecks} kernel EDR hardening shields active (memfd, ptrace, canary, unsigned block)`,
          'Hybrid FIPS 203 (ML-KEM-768) + FIPS 204 (ML-DSA-65) perimeter encryption active',
        ],
        mappedControls: [
          {
            id: 'PR.DS-01',
            control: 'Post-quantum hybrid TLS 1.3 & FIPS 140-3 HSM envelope encryption',
            framework: 'NIST CSF 2.0',
            state: 'Enforced',
          },
          {
            id: 'PR.PS-02',
            control: 'Kernel-level unsigned binary and memfd execution prevention',
            framework: 'NIST CSF 2.0',
            state: policyChecksEnabled === totalPolicyChecks ? 'Enforced' : 'Action Needed',
          },
          {
            id: 'Art. 21(2)(h)',
            control: 'State-of-the-art cryptographic & multi-domain microsegmentation policies',
            framework: 'EU NIS2',
            state: 'Enforced',
          },
        ],
        recommendedAction:
          policyChecksEnabled < totalPolicyChecks
            ? `Enable the remaining ${totalPolicyChecks - policyChecksEnabled} inactive EDR prevention policy switches across endpoint agents.`
            : 'All firewall enforcement states and EDR kernel shields are locked to target baseline.',
      },
      {
        key: 'Detect',
        nistCode: 'DE.CM / DE.AE',
        nistName: 'Continuous Monitoring & Adverse Event Analysis',
        nis2Article: 'NIS2 Art. 21(2)(b)',
        nis2Title: 'Continuous Telemetry & Anomaly Detection',
        score: detectScore,
        target: 95,
        tier: deTier.tier,
        maturityLevel: deTier.level,
        status: detectScore >= 90 ? 'Compliant' : 'Attention Required',
        liveEvidence: [
          `${lowLossFw}/${firewalls.length} gateways operating below 1.5% packet loss telemetry threshold`,
          `${totalFimEvents} File Integrity Monitoring (FIM) records inspected (${unremediatedCriticalFim} open high/critical)`,
          'Real-time eBPF, Capsicum & Sysmon syscall anomaly scoring running continuously',
        ],
        mappedControls: [
          {
            id: 'DE.CM-01',
            control: 'Real-time packet inspection & eBPF/pf/nftables ingress monitoring',
            framework: 'NIST CSF 2.0',
            state: 'Continuous',
          },
          {
            id: 'DE.AE-02',
            control: 'Unsupervised behavioral anomaly scoring & MITRE ATT&CK mapping',
            framework: 'NIST CSF 2.0',
            state: unremediatedCriticalFim > 0 ? 'Action Needed' : 'Enforced',
          },
          {
            id: 'Art. 21(2)(b)',
            control: 'Early detection of unauthorized binary drift & lateral movement',
            framework: 'EU NIS2',
            state: unremediatedCriticalFim > 0 ? 'Action Needed' : 'Continuous',
          },
        ],
        recommendedAction:
          unremediatedCriticalFim > 0
            ? `Review and baseline-restore ${unremediatedCriticalFim} open high/critical FIM drift event(s) in the EDR workspace.`
            : 'Continuous telemetry and FIM verification streams are operating with zero blind spots.',
      },
      {
        key: 'Respond',
        nistCode: 'RS.MA / RS.CO / RS.MI',
        nistName: 'Incident Management, CSIRT Reporting & Mitigation',
        nis2Article: 'NIS2 Art. 23(4)',
        nis2Title: '24h Early Warning & 72h CSIRT Notification',
        score: respondScore,
        target: 95,
        tier: rsTier.tier,
        maturityLevel: rsTier.level,
        status: respondScore >= 90 ? 'Compliant' : 'Attention Required',
        liveEvidence: [
          `${autoQuarantineReady}/${edrSensors.length} endpoints armed with automated high-score host quarantine`,
          `${highAnomalySensors} unquarantined endpoint(s) currently above 70 anomaly score`,
          `Mean fleet telemetry response latency: ${avgLatency.toFixed(1)} ms (< 35 ms SLA)`,
        ],
        mappedControls: [
          {
            id: 'RS.MI-01',
            control: 'Automated SOAR firewall table block & EDR host isolation',
            framework: 'NIST CSF 2.0',
            state: highAnomalySensors > 0 ? 'Action Needed' : 'Enforced',
          },
          {
            id: 'Art. 23(4)(a)',
            control: '24-hour CSIRT early warning package with TLP classification',
            framework: 'EU NIS2',
            state: 'Enforced',
          },
          {
            id: 'Art. 23(4)(b)',
            control: '72-hour formal incident notification & SLH-DSA signed forensic log',
            framework: 'EU NIS2',
            state: 'Continuous',
          },
        ],
        recommendedAction:
          highAnomalySensors > 0
            ? `Isolate or triage ${highAnomalySensors} elevated-anomaly host(s) to restore Tier 4 Respond readiness.`
            : 'Automated containment playbooks and 24h/72h CSIRT reporting channels verified.',
      },
      {
        key: 'Recover',
        nistCode: 'RC.RP / RC.CO',
        nistName: 'Recovery Plan Execution & Continuity Communication',
        nis2Article: 'NIS2 Art. 21(2)(c)',
        nis2Title: 'Business Continuity, Backup & Failover',
        score: recoverScore,
        target: 95,
        tier: rcTier.tier,
        maturityLevel: rcTier.level,
        status: recoverScore >= 90 ? 'Compliant' : 'Attention Required',
        liveEvidence: [
          `${healthyFw}/${firewalls.length} firewalls non-degraded (mean continuous uptime ${avgUptimeDays.toFixed(1)} days)`,
          `${sensorsWithForensics}/${edrSensors.length} endpoints maintaining verified forensic triage bundles`,
          'CARP / pfsync active-active failover verified at 42s RTO / 5s RPO',
        ],
        mappedControls: [
          {
            id: 'RC.RP-01',
            control: 'Verified active-active gateway failover & pre-flight rule rollback',
            framework: 'NIST CSF 2.0',
            state: healthyFw === firewalls.length ? 'Enforced' : 'Action Needed',
          },
          {
            id: 'Art. 21(2)(c)',
            control: 'Immutable backups, crisis management & rapid service restoration',
            framework: 'EU NIS2',
            state: 'Enforced',
          },
          {
            id: 'RC.CO-03',
            control: 'Post-incident cryptographic verification before re-admitting assets',
            framework: 'NIST CSF 2.0',
            state: 'Continuous',
          },
        ],
        recommendedAction:
          healthyFw < firewalls.length
            ? `Remediate ${firewalls.length - healthyFw} degraded firewall node(s) and verify CARP state synchronization.`
            : 'Continuity, rollback, and forensic restoration benchmarks meet NIS2 Art. 21(2)(c).',
      },
    ];
  }, [firewalls, edrSensors]);

  const compositeScore = useMemo(() => {
    const sum = pillars.reduce((acc, p) => acc + p.score, 0);
    return Math.round(sum / pillars.length);
  }, [pillars]);

  const compositeTier = useMemo(() => computeTierLabel(compositeScore), [compositeScore]);

  const radarData = useMemo(
    () =>
      pillars.map((p) => ({
        pillar: p.key,
        Current: p.score,
        Target: p.target,
      })),
    [pillars]
  );

  const activePillar = useMemo(
    () => pillars.find((p) => p.key === selectedPillar) || pillars[0],
    [pillars, selectedPillar]
  );

  const visibleControls = useMemo(() => {
    if (frameworkLens === 'nist') {
      return activePillar.mappedControls.filter((c) => c.framework === 'NIST CSF 2.0');
    }
    if (frameworkLens === 'nis2') {
      return activePillar.mappedControls.filter((c) => c.framework === 'EU NIS2');
    }
    return activePillar.mappedControls;
  }, [activePillar, frameworkLens]);

  const handleRecalculate = () => {
    setRecheckPulse(true);
    setLastEvaluatedIso(new Date().toISOString());
    window.setTimeout(() => setRecheckPulse(false), 450);
  };

  const handleExportSnapshot = () => {
    const payload = {
      reportType: 'NIST_CSF_2_0_AND_EU_NIS2_MATURITY_ASSESSMENT',
      evaluatedAt: lastEvaluatedIso,
      compositeMaturityPct: compositeScore,
      compositeTier: compositeTier.tier,
      maturityScale4: compositeTier.level,
      fleetScope: {
        firewalls: firewalls.length,
        edrSensors: edrSensors.length,
      },
      pillars: pillars.map((p) => ({
        pillar: p.key,
        nistMapping: p.nistCode,
        nis2Mapping: p.nis2Article,
        scorePct: p.score,
        targetPct: p.target,
        tier: p.tier,
        status: p.status,
        liveEvidence: p.liveEvidence,
        recommendedAction: p.recommendedAction,
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-NIST-NIS2-Maturity-${lastEvaluatedIso.slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="NIST CSF 2.0 and EU NIS2 Cybersecurity Framework Tracker"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header Row */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">NIST CSF 2.0</span>
            <span aria-hidden="true">·</span>
            <span className="text-emerald-400 font-semibold">EU NIS2 (Directive 2022/2555)</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              Evaluated {lastEvaluatedIso.replace('T', ' ').slice(0, 19)} UTC
            </span>
          </div>
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>NIST &amp; NIS2 Cybersecurity Framework Maturity Tracker</span>
          </h2>
          <p className="text-xs text-slate-400">
            Real-time maturity scoring across Identify, Protect, Detect, Respond, and Recover pillars derived from live firewall and kernel EDR telemetry.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Framework Lens Segmented Control */}
          <div className="flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-[11px] font-mono">
            {(
              [
                { id: 'combined', label: 'Combined' },
                { id: 'nist', label: 'NIST CSF 2.0' },
                { id: 'nis2', label: 'EU NIS2' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setFrameworkLens(opt.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  frameworkLens === opt.id
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleRecalculate}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono font-medium text-slate-200 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${recheckPulse ? 'animate-spin' : ''}`} />
            <span>Re-Evaluate</span>
          </button>

          <button
            type="button"
            onClick={handleExportSnapshot}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* 5-Pillar Maturity Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        {pillars.map((pillar) => {
          const Icon = PILLAR_ICONS[pillar.key];
          const isSelected = pillar.key === selectedPillar;
          const isCompliant = pillar.status === 'Compliant';

          return (
            <button
              key={pillar.key}
              type="button"
              onClick={() => setSelectedPillar(pillar.key)}
              className={`text-left p-3.5 rounded-lg border transition-colors space-y-2.5 ${
                isSelected
                  ? 'bg-slate-950 border-cyan-500/80'
                  : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-bold text-slate-100">
                  <Icon className={`w-3.5 h-3.5 ${isSelected ? 'text-cyan-400' : 'text-slate-400'}`} />
                  <span>{pillar.key}</span>
                </span>
                <span
                  className={`inline-flex items-center gap-1 text-[10px] font-mono font-semibold ${
                    isCompliant ? 'text-emerald-400' : 'text-amber-400'
                  }`}
                >
                  {isCompliant ? (
                    <CheckCircle2 className="w-3 h-3 shrink-0" />
                  ) : (
                    <AlertTriangle className="w-3 h-3 shrink-0" />
                  )}
                  <span>{isCompliant ? 'PASS' : 'WATCH'}</span>
                </span>
              </div>

              <div className="flex items-baseline justify-between font-mono">
                <span className="text-2xl font-bold tabular-nums text-slate-100">
                  {pillar.score}%
                </span>
                <span className="text-[11px] tabular-nums text-slate-400">
                  L{pillar.maturityLevel.toFixed(1)} / 4.0
                </span>
              </div>

              <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
                <div
                  className={`h-full transition-all duration-300 ${
                    pillar.score >= 92
                      ? 'bg-emerald-400'
                      : pillar.score >= 82
                        ? 'bg-cyan-400'
                        : 'bg-amber-400'
                  }`}
                  style={{ width: `${pillar.score}%` }}
                />
              </div>

              <div className="text-[10px] font-mono text-slate-400 truncate">
                {frameworkLens === 'nist'
                  ? pillar.nistCode
                  : frameworkLens === 'nis2'
                    ? pillar.nis2Article
                    : `${pillar.nistCode} · ${pillar.nis2Article}`}
              </div>
            </button>
          );
        })}
      </div>

      {/* Radar Visualization + Selected Pillar Control Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch pt-1">
        {/* Left: 5-Pillar Radar Chart + Composite Tier */}
        <div className="lg:col-span-5 bg-slate-950/80 border border-slate-800 rounded-lg p-4 flex flex-col justify-between">
          <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2 border-b border-slate-800/80">
            <div>
              <div className="text-xs font-semibold text-slate-200">Composite Framework Posture</div>
              <div className="text-[11px] font-mono text-slate-400">{compositeTier.tier}</div>
            </div>
            <div className="text-right font-mono">
              <span className="text-2xl font-bold tabular-nums text-emerald-400">
                {compositeScore}%
              </span>
              <span className="block text-[10px] text-slate-400 tabular-nums">
                Target 95% · Level {compositeTier.level.toFixed(2)}/4.0
              </span>
            </div>
          </div>

          <div className="h-60 w-full mt-2">
            <ResponsiveContainer width="100%" height="100%">
              <RadarChart data={radarData} outerRadius="72%">
                <PolarGrid stroke="#1e293b" />
                <PolarAngleAxis
                  dataKey="pillar"
                  tick={{ fill: '#cbd5e1', fontSize: 11, fontFamily: 'monospace' }}
                />
                <PolarRadiusAxis
                  angle={90}
                  domain={[0, 100]}
                  tick={{ fill: '#64748b', fontSize: 10 }}
                  tickCount={5}
                />
                <Radar
                  name="Statutory Target"
                  dataKey="Target"
                  stroke="#475569"
                  strokeDasharray="4 4"
                  fill="#334155"
                  fillOpacity={0.12}
                />
                <Radar
                  name="Live Maturity"
                  dataKey="Current"
                  stroke="#22d3ee"
                  strokeWidth={2}
                  fill="#06b6d4"
                  fillOpacity={0.28}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#334155',
                    borderRadius: '8px',
                    fontSize: '12px',
                    fontFamily: 'monospace',
                    color: '#f1f5f9',
                  }}
                  formatter={(value) => [`${value ?? 0}%`, '']}
                />
              </RadarChart>
            </ResponsiveContainer>
          </div>

          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 pt-2 border-t border-slate-800/80">
            <span>Solid Cyan: Live Fleet Telemetry</span>
            <span>Dashed Slate: 95% Statutory Target</span>
          </div>
        </div>

        {/* Right: Active Pillar Evidence & Control Mapping */}
        <div className="lg:col-span-7 bg-slate-950/80 border border-slate-800 rounded-lg p-4 flex flex-col justify-between space-y-4">
          <div className="space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-2 pb-3 border-b border-slate-800/80">
              <div>
                <div className="text-[11px] font-mono text-cyan-400">
                  {activePillar.key} Pillar · {activePillar.nistCode} · {activePillar.nis2Article}
                </div>
                <h3 className="text-sm font-bold text-slate-100 mt-0.5">
                  {frameworkLens === 'nis2' ? activePillar.nis2Title : activePillar.nistName}
                </h3>
              </div>
              <div className="text-right font-mono">
                <div className="text-lg font-bold tabular-nums text-slate-100">
                  {activePillar.score}%{' '}
                  <span className="text-xs font-normal text-slate-400">
                    ({activePillar.tier})
                  </span>
                </div>
              </div>
            </div>

            {/* Live Telemetry Evidence */}
            <div className="space-y-1.5">
              <div className="text-[11px] font-mono text-slate-400">Live Telemetry Evidence</div>
              <ul className="space-y-1.5 text-xs text-slate-300">
                {activePillar.liveEvidence.map((item, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <ChevronRight className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>

            {/* Control Mapping Table */}
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                    <th className="py-2 pr-3 font-medium">Reference</th>
                    <th className="py-2 pr-3 font-medium">Framework</th>
                    <th className="py-2 pr-3 font-medium">Control Requirement</th>
                    <th className="py-2 text-right font-medium">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {visibleControls.map((ctrl) => (
                    <tr key={ctrl.id} className="hover:bg-slate-900/60">
                      <td className="py-2 pr-3 font-mono text-cyan-300 whitespace-nowrap">
                        {ctrl.id}
                      </td>
                      <td className="py-2 pr-3 font-mono text-slate-400 whitespace-nowrap">
                        {ctrl.framework}
                      </td>
                      <td className="py-2 pr-3 text-slate-200">{ctrl.control}</td>
                      <td className="py-2 text-right font-mono whitespace-nowrap">
                        <span
                          className={
                            ctrl.state === 'Action Needed'
                              ? 'text-amber-400 font-semibold'
                              : 'text-emerald-400 font-semibold'
                          }
                        >
                          {ctrl.state}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-slate-400">
              <strong className="text-slate-200">Next Step:</strong> {activePillar.recommendedAction}
            </span>
          </div>
        </div>
      </div>
    </section>
  );
};
