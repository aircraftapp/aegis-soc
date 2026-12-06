import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileCheck2,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  Zap,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';

interface CyberInsuranceComplianceReadinessPanelProps {
  compositeUptimePct: number;
  onlineFw: number;
  totalFw: number;
  onlineSensors: number;
  totalSensors: number;
  pqcRotationCount: number;
}

interface UnderwritingControlMapping {
  id: string;
  shortLabel: string;
  requirement: string;
  cisDoraMapping: string;
  weight: number;
  baselineCoveragePct: number;
  hardenedStatus: 'HARDENED' | 'PARTIAL_DRIFT';
  evidenceArtifact: string;
  remediationNote: string;
}

const INITIAL_UNDERWRITING_MAPPINGS: UnderwritingControlMapping[] = [
  {
    id: 'uw-mfa',
    shortLabel: 'MFA Coverage',
    requirement: 'Universal Phishing-Resistant MFA (FIDO2 / WebAuthn)',
    cisDoraMapping: 'CIS-OS-2.1.6 · DORA Art. 9(4)',
    weight: 20,
    baselineCoveragePct: 98.4,
    hardenedStatus: 'HARDENED',
    evidenceArtifact: 'Keystone + ZTNA Identity Policy Export (0 SMS/Voice fallback)',
    remediationNote: 'Enforce FIDO2 hardware key requirement on remaining 2 service break-glass accounts.',
  },
  {
    id: 'uw-backups',
    shortLabel: 'Immutable Backups',
    requirement: 'Immutable 3-2-1-1 Air-Gapped WORM Backups & RTO Proof',
    cisDoraMapping: 'CIS-CEPH-3.1.4 · DORA Art. 12(1–2)',
    weight: 20,
    baselineCoveragePct: 86.0,
    hardenedStatus: 'PARTIAL_DRIFT',
    evidenceArtifact: 'Ceph RGW S3 Object Lock (COMPLIANCE 90d) + Cinder Off-Site Mirror',
    remediationNote: 'Upgrade secondary RGW DR vault from GOVERNANCE to COMPLIANCE WORM lock.',
  },
  {
    id: 'uw-audit-trails',
    shortLabel: 'Offline Audit Trails',
    requirement: 'Offline / Tamper-Evident Cryptographic Audit Trails',
    cisDoraMapping: 'CIS-K8S-1.2.15 · DORA Art. 10 & 17',
    weight: 15,
    baselineCoveragePct: 99.6,
    hardenedStatus: 'HARDENED',
    evidenceArtifact: 'Ed25519 Signed Forensic Chain + WORM-Sealed Syslog/SIEM Export',
    remediationNote: 'Verify hourly offline HSM digest sealing to cold-vault storage.',
  },
  {
    id: 'uw-edr-soc',
    shortLabel: 'EDR/XDR + 24/7 SOC',
    requirement: '100% Behavioral EDR/XDR Coverage & 24/7 SOC Triage',
    cisDoraMapping: 'CIS-OS-4.1.7 · DORA Art. 10(2)',
    weight: 15,
    baselineCoveragePct: 100.0,
    hardenedStatus: 'HARDENED',
    evidenceArtifact: 'eBPF Kernel Sensor Fleet Report + Automated <1.2s SOAR Isolation',
    remediationNote: 'Maintain 100% online heartbeat across all compute and edge sensors.',
  },
  {
    id: 'uw-pam-jit',
    shortLabel: 'PAM & JIT Access',
    requirement: 'Privileged Access Management (Zero Standing Root)',
    cisDoraMapping: 'CIS-K8S-5.2.6 · DORA Art. 28–30',
    weight: 15,
    baselineCoveragePct: 91.5,
    hardenedStatus: 'PARTIAL_DRIFT',
    evidenceArtifact: 'Four-Eyes Break-Glass PAM Vault + Short-Lived SPIFFE Leaf Certs',
    remediationNote: 'Remove allowPrivilegeEscalation exemption on payments-telemetry sidecar.',
  },
  {
    id: 'uw-ztna-patch',
    shortLabel: 'ZTNA & KEV Patching',
    requirement: 'ZTNA Micro-Segmentation & <14d CISA KEV Patch SLA',
    cisDoraMapping: 'CIS-OS-3.5.1 · DORA Art. 9(2–3)',
    weight: 15,
    baselineCoveragePct: 96.8,
    hardenedStatus: 'HARDENED',
    evidenceArtifact: 'Multi-OS nftables/PF ZTNA Rules + Bulk OOB Firmware PSIRT Scan',
    remediationNote: 'Keep ML-KEM-768 PQC tunnels active with zero classical TLS downgrade.',
  },
];

export const CyberInsuranceComplianceReadinessPanel: React.FC<
  CyberInsuranceComplianceReadinessPanelProps
> = ({
  compositeUptimePct,
  onlineFw,
  totalFw,
  onlineSensors,
  totalSensors,
  pqcRotationCount,
}) => {
  const [controls, setControls] = useState<UnderwritingControlMapping[]>(
    INITIAL_UNDERWRITING_MAPPINGS
  );
  const [lastUpdatedZ, setLastUpdatedZ] = useState<string>(() => formatZuluTime());
  const [notice, setNotice] = useState<string | null>(null);

  const infraHealthMultiplier = useMemo(() => {
    const fwRatio = totalFw > 0 ? onlineFw / totalFw : 1;
    const sensorRatio = totalSensors > 0 ? onlineSensors / totalSensors : 1;
    const uptimeFactor = Math.min(1, Math.max(0.85, compositeUptimePct / 99.9));
    return Number((0.4 * fwRatio + 0.4 * sensorRatio + 0.2 * uptimeFactor).toFixed(4));
  }, [compositeUptimePct, onlineFw, totalFw, onlineSensors, totalSensors]);

  const effectiveControls = useMemo(() => {
    const sensorCoverage = totalSensors > 0 ? Number(((onlineSensors / totalSensors) * 100).toFixed(1)) : 100;
    return controls.map((ctrl) => {
      if (ctrl.id === 'uw-edr-soc') {
        const cov = Math.min(ctrl.baselineCoveragePct, sensorCoverage);
        return {
          ...ctrl,
          effectiveCoveragePct: cov,
          effectiveStatus: cov >= 98 ? ('HARDENED' as const) : ('PARTIAL_DRIFT' as const),
        };
      }
      return {
        ...ctrl,
        effectiveCoveragePct: ctrl.baselineCoveragePct,
        effectiveStatus: ctrl.hardenedStatus,
      };
    });
  }, [controls, onlineSensors, totalSensors]);

  const scoreMetrics = useMemo(() => {
    const weightedSum = effectiveControls.reduce(
      (sum, c) => sum + (c.effectiveCoveragePct / 100) * c.weight,
      0
    );
    const pqcBonus = pqcRotationCount > 0 ? 1.5 : 0;
    const riskTransferScore = Number(
      Math.min(100, Math.max(0, weightedSum * infraHealthMultiplier + pqcBonus)).toFixed(1)
    );

    const hardenedCount = effectiveControls.filter((c) => c.effectiveStatus === 'HARDENED').length;
    const driftCount = effectiveControls.length - hardenedCount;

    const underwritingTier =
      riskTransferScore >= 94 && driftCount === 0
        ? {
            label: 'TIER-1 PREFERRED UNDERWRITING',
            color: 'text-emerald-300',
            premiumImpact: 'Est. -22% to -28% Premium Credit · Zero Ransomware Sub-Limit',
          }
        : riskTransferScore >= 85
        ? {
            label: 'TIER-2 STANDARD INSURABLE',
            color: 'text-cyan-300',
            premiumImpact: 'Est. -10% to -14% Credit · Remediate Open Drifts for Tier-1',
          }
        : {
            label: 'CONDITIONAL / CO-INSURANCE RISK',
            color: 'text-rose-300',
            premiumImpact: 'Elevated Retention / Exclusions Likely Until Controls Hardened',
          };

    return {
      riskTransferScore,
      hardenedCount,
      driftCount,
      underwritingTier,
    };
  }, [effectiveControls, infraHealthMultiplier, pqcRotationCount]);

  const gaugeData = useMemo(
    () => [
      {
        name: 'Risk Transfer Score',
        value: scoreMetrics.riskTransferScore,
        color:
          scoreMetrics.riskTransferScore >= 94
            ? '#10b981'
            : scoreMetrics.riskTransferScore >= 85
            ? '#22d3ee'
            : '#f43f5e',
      },
      {
        name: 'Residual Uninsured Gap',
        value: Number(Math.max(0, 100 - scoreMetrics.riskTransferScore).toFixed(1)),
        color: '#1e293b',
      },
    ],
    [scoreMetrics.riskTransferScore]
  );

  const chartData = useMemo(
    () =>
      effectiveControls.map((c) => ({
        name: c.shortLabel,
        coverage: c.effectiveCoveragePct,
        hardened: c.effectiveStatus === 'HARDENED',
      })),
    [effectiveControls]
  );

  const handleHardenControl = (controlId: string) => {
    const nowZ = formatZuluTime();
    const target = controls.find((c) => c.id === controlId);
    setControls((prev) =>
      prev.map((c) =>
        c.id === controlId
          ? {
              ...c,
              baselineCoveragePct: 100.0,
              hardenedStatus: 'HARDENED',
            }
          : c
      )
    );
    setLastUpdatedZ(nowZ);
    if (target) {
      setNotice(
        `[${nowZ}] Hardened "${target.shortLabel}" (${target.cisDoraMapping}) to 100% underwriting compliance — Risk Transfer Score recalculated.`
      );
    }
  };

  const handleHardenAll = () => {
    const nowZ = formatZuluTime();
    setControls((prev) =>
      prev.map((c) => ({
        ...c,
        baselineCoveragePct: 100.0,
        hardenedStatus: 'HARDENED',
      }))
    );
    setLastUpdatedZ(nowZ);
    setNotice(
      `[${nowZ}] All 6 cyber insurance underwriting controls attested at 100% CIS/DORA baseline — Tier-1 Preferred Underwriting achieved.`
    );
  };

  const handleSimulateControlGap = () => {
    const nowZ = formatZuluTime();
    const hardenedItems = controls.filter((c) => c.hardenedStatus === 'HARDENED' && c.id !== 'uw-edr-soc');
    const chosen = hardenedItems[0] ?? controls[0];
    setControls((prev) =>
      prev.map((c) =>
        c.id === chosen.id
          ? {
              ...c,
              baselineCoveragePct: 74.0,
              hardenedStatus: 'PARTIAL_DRIFT',
            }
          : c
      )
    );
    setLastUpdatedZ(nowZ);
    setNotice(
      `[${nowZ}] Simulated underwriting coverage gap on "${chosen.shortLabel}" (74.0%) — observe immediate Risk Transfer Score & tier impact.`
    );
  };

  return (
    <section
      aria-label="Cyber Insurance Compliance Readiness"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className={`font-semibold ${scoreMetrics.underwritingTier.color}`}>
              {scoreMetrics.underwritingTier.label}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-slate-200">
              Risk Transfer Score {scoreMetrics.riskTransferScore.toFixed(1)} / 100
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              {scoreMetrics.hardenedCount}/{effectiveControls.length} Controls Hardened
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Updated {lastUpdatedZ}</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <FileCheck2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>
              Cyber Insurance Compliance Readiness — CIS / DORA Underwriting Map &amp; Risk Transfer Score
            </span>
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
          <button
            type="button"
            onClick={handleSimulateControlGap}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-rose-950/40 border border-slate-700 hover:border-rose-600/60 text-amber-200 transition-colors cursor-pointer"
          >
            <Zap className="w-3 h-3 text-amber-400" />
            <span>Simulate Underwriting Gap</span>
          </button>

          {scoreMetrics.driftCount > 0 && (
            <button
              type="button"
              onClick={handleHardenAll}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold transition-colors cursor-pointer"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>Harden All Controls ({scoreMetrics.driftCount})</span>
            </button>
          )}
        </div>
      </div>

      {notice && (
        <div className="rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-2 text-xs font-mono text-cyan-200 flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{notice}</span>
          </span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-[11px] text-slate-400 hover:text-slate-200 cursor-pointer shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Top Row: Risk Transfer Score Gauge (5 cols) + Underwriting Pillar Coverage Chart (7 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-5 p-4 rounded-lg bg-slate-950/70 border border-slate-800 flex flex-col justify-between gap-3">
          <div className="flex items-center justify-between text-[11px] font-mono">
            <span className="text-slate-300 font-semibold flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-cyan-400" />
              <span>Infrastructure Risk Transfer Score</span>
            </span>
            <span className="text-slate-400 tabular-nums">Target &ge; 94.0</span>
          </div>

          <div className="relative h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={gaugeData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="82%"
                  startAngle={180}
                  endAngle={0}
                  innerRadius="68%"
                  outerRadius="96%"
                  stroke="none"
                  isAnimationActive={true}
                  animationDuration={450}
                >
                  {gaugeData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#1e293b',
                    borderRadius: '6px',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                    color: '#e2e8f0',
                  }}
                  formatter={(value, name) => [`${Number(value ?? 0).toFixed(1)} / 100`, String(name ?? '')]}
                />
              </PieChart>
            </ResponsiveContainer>

            <div className="pointer-events-none absolute inset-x-0 bottom-2 flex flex-col items-center">
              <div
                className={`text-3xl font-bold font-mono tabular-nums leading-none ${scoreMetrics.underwritingTier.color}`}
              >
                {scoreMetrics.riskTransferScore.toFixed(1)}
              </div>
              <div className="text-[11px] font-mono text-slate-400 mt-1">
                out of 100 · Live Fleet Weighted
              </div>
            </div>
          </div>

          <div className="pt-2.5 border-t border-slate-800 space-y-1 text-[11px] font-mono">
            <div className={`font-semibold ${scoreMetrics.underwritingTier.color}`}>
              {scoreMetrics.underwritingTier.premiumImpact}
            </div>
            <div className="text-slate-400 tabular-nums">
              Fleet Modifiers: {onlineFw}/{totalFw} Firewalls · {onlineSensors}/{totalSensors} EDRs ·{' '}
              {compositeUptimePct}% Uptime · {pqcRotationCount} PQC Rotations
            </div>
          </div>
        </div>

        <div className="xl:col-span-7 p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between text-[11px] font-mono">
            <span className="text-slate-200 font-semibold">
              Underwriting Control Coverage vs. 95% Carrier Minimum
            </span>
            <span className="text-emerald-400 tabular-nums">95% Binding Line</span>
          </div>

          <div className="h-52 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={chartData}
                layout="vertical"
                margin={{ top: 4, right: 20, left: 16, bottom: 4 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                <XAxis
                  type="number"
                  domain={[0, 100]}
                  tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                  unit="%"
                />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={118}
                  tick={{ fill: '#cbd5e1', fontSize: 10.5, fontFamily: 'monospace' }}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#1e293b',
                    borderRadius: '6px',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                    color: '#e2e8f0',
                  }}
                  formatter={(value) => [`${Number(value ?? 0).toFixed(1)}%`, 'Verified Coverage']}
                />
                <ReferenceLine x={95} stroke="#10b981" strokeDasharray="4 4" />
                <Bar dataKey="coverage" radius={[0, 4, 4, 0]} barSize={16}>
                  {chartData.map((entry) => (
                    <Cell
                      key={entry.name}
                      fill={
                        entry.hardened && entry.coverage >= 95
                          ? '#10b981'
                          : entry.coverage >= 85
                          ? '#f59e0b'
                          : '#f43f5e'
                      }
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Detailed CIS / DORA to Cyber Insurance Underwriting Matrix */}
      <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 font-mono text-[10.5px] uppercase text-slate-400 bg-slate-950">
              <th className="py-2.5 px-3 font-semibold">Underwriting Requirement</th>
              <th className="py-2.5 px-3 font-semibold">CIS / DORA Mapping</th>
              <th className="py-2.5 px-3 font-semibold">Verified Evidence Artifact</th>
              <th className="py-2.5 px-3 font-semibold text-right">Coverage / Weight</th>
              <th className="py-2.5 px-3 font-semibold text-right">Status &amp; Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {effectiveControls.map((ctrl) => {
              const isHardened = ctrl.effectiveStatus === 'HARDENED';
              return (
                <tr
                  key={ctrl.id}
                  className={
                    isHardened
                      ? 'hover:bg-slate-900/60 transition-colors'
                      : 'bg-amber-950/15 hover:bg-amber-950/25 transition-colors'
                  }
                >
                  <td className="py-3 px-3 align-top">
                    <div className="font-semibold text-slate-100">{ctrl.requirement}</div>
                    {!isHardened && (
                      <div className="text-[11px] text-amber-300/90 mt-0.5">
                        Gap: {ctrl.remediationNote}
                      </div>
                    )}
                  </td>
                  <td className="py-3 px-3 align-top font-mono text-[11px] text-cyan-300 whitespace-nowrap">
                    {ctrl.cisDoraMapping}
                  </td>
                  <td className="py-3 px-3 align-top text-slate-300 max-w-sm leading-relaxed">
                    {ctrl.evidenceArtifact}
                  </td>
                  <td className="py-3 px-3 align-top font-mono text-right tabular-nums whitespace-nowrap">
                    <div
                      className={`font-bold ${
                        ctrl.effectiveCoveragePct >= 95
                          ? 'text-emerald-300'
                          : ctrl.effectiveCoveragePct >= 85
                          ? 'text-amber-300'
                          : 'text-rose-300'
                      }`}
                    >
                      {ctrl.effectiveCoveragePct.toFixed(1)}%
                    </div>
                    <div className="text-[10px] text-slate-500">Weight {ctrl.weight}%</div>
                  </td>
                  <td className="py-3 px-3 align-top text-right font-mono whitespace-nowrap">
                    {isHardened ? (
                      <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        <span>Hardened</span>
                      </span>
                    ) : (
                      <div className="flex flex-col items-end gap-1.5">
                        <span className="inline-flex items-center gap-1 text-amber-300 font-semibold text-[11px]">
                          {ctrl.effectiveCoveragePct < 80 ? (
                            <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                          ) : (
                            <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                          )}
                          <span>Partial Drift</span>
                        </span>
                        <button
                          type="button"
                          onClick={() => handleHardenControl(ctrl.id)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-[10.5px] transition-colors cursor-pointer"
                        >
                          <Wrench className="w-3 h-3" />
                          <span>Harden to 100%</span>
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
};
