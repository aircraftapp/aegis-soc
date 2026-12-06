import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Calculator,
  CheckCircle2,
  FileCheck2,
  Filter,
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
import cyberUnderwritingGraphic from '../assets/images/cyber_underwriting_shield_1796567768973.jpg';

export type InsuranceStandardId = 'ALL' | 'LLOYDS' | 'EU_CRA' | 'MARSH_CHUBB';

interface CyberInsuranceComplianceReadinessPanelProps {
  compositeUptimePct: number;
  onlineFw: number;
  totalFw: number;
  onlineSensors: number;
  totalSensors: number;
  pqcRotationCount: number;
  onScoreChange?: (score: number, hardeningPct: number, standardLabel: string) => void;
}

interface UnderwritingControlMapping {
  id: string;
  shortLabel: string;
  requirement: string;
  cisDoraMapping: string;
  weight: number;
  standardWeights: Partial<Record<InsuranceStandardId, number>>;
  standardClauses: Partial<Record<InsuranceStandardId, string>>;
  baselineCoveragePct: number;
  hardenedStatus: 'HARDENED' | 'PARTIAL_DRIFT';
  evidenceArtifact: string;
  remediationNote: string;
}

const INSURANCE_STANDARDS: Array<{
  id: InsuranceStandardId;
  label: string;
  shortLabel: string;
  bindingThreshold: number;
  frameworkNote: string;
}> = [
  {
    id: 'ALL',
    label: 'Unified Multi-Carrier Baseline',
    shortLabel: 'All Standards',
    bindingThreshold: 94.0,
    frameworkNote: 'Composite underwriting posture across Lloyd’s, EU CRA & Tier-1 carriers',
  },
  {
    id: 'LLOYDS',
    label: 'Lloyd’s of London (LMA5567)',
    shortLabel: "Lloyd's of London",
    bindingThreshold: 95.0,
    frameworkNote: 'LMA5567 catastrophic & nation-state exclusion resilience + ransomware controls',
  },
  {
    id: 'EU_CRA',
    label: 'EU Cyber Resilience Act (CRA)',
    shortLabel: 'Cyber Resilience Act',
    bindingThreshold: 93.0,
    frameworkNote: 'EU 2024/2847 Annex I SBOM, 24h ENISA vulnerability notice & PQC crypto agility',
  },
  {
    id: 'MARSH_CHUBB',
    label: 'Marsh / Chubb / Beazley',
    shortLabel: 'Marsh & Chubb',
    bindingThreshold: 94.5,
    frameworkNote: 'Top-12 ransomware underwriting controls: FIDO2 MFA, WORM backups & 24/7 XDR',
  },
];

type IndustrySectorId = 'FINANCE' | 'TELECOM' | 'HEALTHCARE' | 'ENERGY';

const SECTOR_INCIDENT_MODELS: Record<
  IndustrySectorId,
  {
    label: string;
    baseBreachCostEurM: number;
    hourlyDowntimeEurM: number;
    regulatoryFineFactor: number;
    benchmarkSource: string;
  }
> = {
  FINANCE: {
    label: 'Financial Services (DORA)',
    baseBreachCostEurM: 6.1,
    hourlyDowntimeEurM: 0.42,
    regulatoryFineFactor: 1.45,
    benchmarkSource: 'IBM/Ponemon Financial Sector + EU DORA Art. 50',
  },
  TELECOM: {
    label: 'Telecom & Subsea Carrier',
    baseBreachCostEurM: 5.4,
    hourlyDowntimeEurM: 0.38,
    regulatoryFineFactor: 1.3,
    benchmarkSource: 'ENISA NIS2 Critical Telecom Baseline',
  },
  HEALTHCARE: {
    label: 'Healthcare & Sovereign Cloud',
    baseBreachCostEurM: 7.8,
    hourlyDowntimeEurM: 0.31,
    regulatoryFineFactor: 1.35,
    benchmarkSource: 'High-Sensitivity PHI / Sovereign Cloud Benchmark',
  },
  ENERGY: {
    label: 'Energy & Critical OT',
    baseBreachCostEurM: 5.9,
    hourlyDowntimeEurM: 0.46,
    regulatoryFineFactor: 1.25,
    benchmarkSource: 'Critical Infrastructure OT Outage Cost Model',
  },
};

const INITIAL_UNDERWRITING_MAPPINGS: UnderwritingControlMapping[] = [
  {
    id: 'uw-mfa',
    shortLabel: 'MFA Coverage',
    requirement: 'Universal Phishing-Resistant MFA (FIDO2 / WebAuthn)',
    cisDoraMapping: 'CIS-OS-2.1.6 · DORA Art. 9(4)',
    weight: 16,
    standardWeights: { ALL: 16, LLOYDS: 18, EU_CRA: 14, MARSH_CHUBB: 22 },
    standardClauses: {
      LLOYDS: 'LMA5567 §3.1 Access Control',
      EU_CRA: 'CRA Annex I §1(2)(d)',
      MARSH_CHUBB: 'Marsh Core Control #1',
    },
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
    weight: 18,
    standardWeights: { ALL: 18, LLOYDS: 24, MARSH_CHUBB: 24 },
    standardClauses: {
      LLOYDS: 'LMA5567 §4.2 Ransomware Recovery',
      MARSH_CHUBB: 'Chubb Immutable Vault Mandate',
    },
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
    weight: 14,
    standardWeights: { ALL: 14, LLOYDS: 14, EU_CRA: 16, MARSH_CHUBB: 12 },
    standardClauses: {
      LLOYDS: 'LMA5567 §5.1 Forensic Preservation',
      EU_CRA: 'CRA Annex I §1(2)(k) Logging',
      MARSH_CHUBB: 'Beazley SIEM Retention Req',
    },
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
    weight: 14,
    standardWeights: { ALL: 14, LLOYDS: 18, MARSH_CHUBB: 22 },
    standardClauses: {
      LLOYDS: 'LMA5567 §3.4 Continuous EDR',
      MARSH_CHUBB: 'Marsh Core Control #2 (24/7 MDR)',
    },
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
    weight: 12,
    standardWeights: { ALL: 12, LLOYDS: 10, EU_CRA: 14, MARSH_CHUBB: 20 },
    standardClauses: {
      LLOYDS: 'LMA5567 §3.2 Admin Isolation',
      EU_CRA: 'CRA Annex I §1(2)(c) Least Privilege',
      MARSH_CHUBB: 'Chubb PAM Zero Standing Root',
    },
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
    weight: 12,
    standardWeights: { ALL: 12, EU_CRA: 22 },
    standardClauses: {
      EU_CRA: 'CRA Art. 13(5) & Annex I §2 Patching',
    },
    baselineCoveragePct: 96.8,
    hardenedStatus: 'HARDENED',
    evidenceArtifact: 'Multi-OS nftables/PF ZTNA Rules + Bulk OOB Firmware PSIRT Scan',
    remediationNote: 'Keep ML-KEM-768 PQC tunnels active with zero classical TLS downgrade.',
  },
  {
    id: 'uw-cra-sbom',
    shortLabel: 'SBOM & 24h ENISA',
    requirement: 'Signed CycloneDX SBOM & 24h ENISA Vulnerability Disclosure',
    cisDoraMapping: 'CRA Art. 14(2) · DORA Art. 19',
    weight: 8,
    standardWeights: { ALL: 8, EU_CRA: 20 },
    standardClauses: {
      EU_CRA: 'CRA Art. 14(2) & Annex I §2(1) SBOM',
    },
    baselineCoveragePct: 88.5,
    hardenedStatus: 'PARTIAL_DRIFT',
    evidenceArtifact: 'Signed Container SBOM Registry + Automated ENISA CSIRT Feed',
    remediationNote: 'Attach CycloneDX 1.5 attestations to 3 legacy OpenStack Octavia amphora images.',
  },
  {
    id: 'uw-lloyds-sovereign',
    shortLabel: 'State-Op Isolation',
    requirement: 'Sovereign Attribution & Catastrophic Failover (LMA5567)',
    cisDoraMapping: 'LMA5567 War Clause · DORA Art. 11',
    weight: 6,
    standardWeights: { ALL: 6, LLOYDS: 16, EU_CRA: 14 },
    standardClauses: {
      LLOYDS: 'LMA5567 State-Backed Exclusion Carve-Back',
      EU_CRA: 'CRA Art. 10 Post-Quantum Crypto Agility',
    },
    baselineCoveragePct: 97.4,
    hardenedStatus: 'HARDENED',
    evidenceArtifact: 'ML-KEM-768 Sovereign Keys + Dual Subsea/LEO Satcom Continuity Proof',
    remediationNote: 'Maintain cryptographic custody inside sovereign EU/UAE HSM partitions.',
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
  onScoreChange,
}) => {
  const [controls, setControls] = useState<UnderwritingControlMapping[]>(
    INITIAL_UNDERWRITING_MAPPINGS
  );
  const [selectedStandard, setSelectedStandard] = useState<InsuranceStandardId>('ALL');
  const [selectedSector, setSelectedSector] = useState<IndustrySectorId>('FINANCE');
  const [annualRevenueEurM, setAnnualRevenueEurM] = useState<number>(480);
  const [activeCvssScore, setActiveCvssScore] = useState<number>(6.8);
  const [outageHours, setOutageHours] = useState<number>(8);
  const [lastUpdatedZ, setLastUpdatedZ] = useState<string>(() => formatZuluTime());
  const [notice, setNotice] = useState<string | null>(null);

  const activeStandardSpec = useMemo(
    () => INSURANCE_STANDARDS.find((s) => s.id === selectedStandard) ?? INSURANCE_STANDARDS[0],
    [selectedStandard]
  );

  const infraHealthMultiplier = useMemo(() => {
    const fwRatio = totalFw > 0 ? onlineFw / totalFw : 1;
    const sensorRatio = totalSensors > 0 ? onlineSensors / totalSensors : 1;
    const uptimeFactor = Math.min(1, Math.max(0.85, compositeUptimePct / 99.9));
    return Number((0.4 * fwRatio + 0.4 * sensorRatio + 0.2 * uptimeFactor).toFixed(4));
  }, [compositeUptimePct, onlineFw, totalFw, onlineSensors, totalSensors]);

  const effectiveControls = useMemo(() => {
    const sensorCoverage =
      totalSensors > 0 ? Number(((onlineSensors / totalSensors) * 100).toFixed(1)) : 100;

    const matching = controls.filter(
      (ctrl) => (ctrl.standardWeights[selectedStandard] ?? 0) > 0
    );
    const totalRawWeight = matching.reduce(
      (sum, ctrl) => sum + (ctrl.standardWeights[selectedStandard] ?? ctrl.weight),
      0
    );

    return matching.map((ctrl) => {
      const rawWeight = ctrl.standardWeights[selectedStandard] ?? ctrl.weight;
      const normalizedWeight =
        totalRawWeight > 0 ? Number(((rawWeight / totalRawWeight) * 100).toFixed(1)) : ctrl.weight;
      const clauseLabel =
        ctrl.standardClauses[selectedStandard] ?? ctrl.cisDoraMapping;

      if (ctrl.id === 'uw-edr-soc') {
        const cov = Math.min(ctrl.baselineCoveragePct, sensorCoverage);
        return {
          ...ctrl,
          activeWeight: normalizedWeight,
          activeClause: clauseLabel,
          effectiveCoveragePct: cov,
          effectiveStatus: cov >= 98 ? ('HARDENED' as const) : ('PARTIAL_DRIFT' as const),
        };
      }
      return {
        ...ctrl,
        activeWeight: normalizedWeight,
        activeClause: clauseLabel,
        effectiveCoveragePct: ctrl.baselineCoveragePct,
        effectiveStatus: ctrl.hardenedStatus,
      };
    });
  }, [controls, onlineSensors, totalSensors, selectedStandard]);

  const scoreMetrics = useMemo(() => {
    const weightedSum = effectiveControls.reduce(
      (sum, c) => sum + (c.effectiveCoveragePct / 100) * c.activeWeight,
      0
    );
    const pqcBonus = pqcRotationCount > 0 ? (selectedStandard === 'EU_CRA' ? 2.0 : 1.5) : 0;
    const riskTransferScore = Number(
      Math.min(100, Math.max(0, weightedSum * infraHealthMultiplier + pqcBonus)).toFixed(1)
    );

    const avgHardeningPct =
      effectiveControls.length > 0
        ? Number(
            (
              effectiveControls.reduce((sum, c) => sum + c.effectiveCoveragePct, 0) /
              effectiveControls.length
            ).toFixed(1)
          )
        : 100;

    const hardenedCount = effectiveControls.filter((c) => c.effectiveStatus === 'HARDENED').length;
    const driftCount = effectiveControls.length - hardenedCount;
    const bindingFloor = activeStandardSpec.bindingThreshold;

    const underwritingTier =
      riskTransferScore >= bindingFloor && driftCount === 0
        ? {
            label: 'TIER-1 PREFERRED UNDERWRITING',
            color: 'text-emerald-300',
            premiumImpact: `Meets ${activeStandardSpec.shortLabel} Tier-1 · Est. -22% to -28% Premium Credit`,
          }
        : riskTransferScore >= 85
        ? {
            label: 'TIER-2 STANDARD INSURABLE',
            color: 'text-cyan-300',
            premiumImpact: `Est. -10% to -14% Credit · Remediate ${driftCount} ${activeStandardSpec.shortLabel} Drift${
              driftCount === 1 ? '' : 's'
            } for Tier-1`,
          }
        : {
            label: 'CONDITIONAL / CO-INSURANCE RISK',
            color: 'text-rose-300',
            premiumImpact: `Elevated Retention / Exclusions Likely Under ${activeStandardSpec.shortLabel}`,
          };

    return {
      riskTransferScore,
      avgHardeningPct,
      hardenedCount,
      driftCount,
      underwritingTier,
    };
  }, [
    effectiveControls,
    infraHealthMultiplier,
    pqcRotationCount,
    selectedStandard,
    activeStandardSpec,
  ]);

  useEffect(() => {
    if (onScoreChange) {
      onScoreChange(
        scoreMetrics.riskTransferScore,
        scoreMetrics.avgHardeningPct,
        activeStandardSpec.label
      );
    }
  }, [
    onScoreChange,
    scoreMetrics.riskTransferScore,
    scoreMetrics.avgHardeningPct,
    activeStandardSpec.label,
  ]);

  const gaugeData = useMemo(
    () => [
      {
        name: 'Risk Transfer Score',
        value: scoreMetrics.riskTransferScore,
        color:
          scoreMetrics.riskTransferScore >= activeStandardSpec.bindingThreshold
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
    [scoreMetrics.riskTransferScore, activeStandardSpec.bindingThreshold]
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

  // Projected Revenue-at-Risk Impact Calculator correlated with active CVSS & Risk Transfer Score
  const revenueAtRisk = useMemo(() => {
    const sector = SECTOR_INCIDENT_MODELS[selectedSector];
    // Vulnerability severity multiplier scales steeply above CVSS 7.0
    const cvssMultiplier = Number((0.45 + Math.pow(activeCvssScore / 10, 1.65) * 1.45).toFixed(3));
    const revenueScale = Math.max(0.4, annualRevenueEurM / 400);
    const directOutageEurM = sector.hourlyDowntimeEurM * outageHours * revenueScale;
    const breachAndFineEurM =
      sector.baseBreachCostEurM * cvssMultiplier * sector.regulatoryFineFactor;
    const grossExposureEurM = Number((directOutageEurM + breachAndFineEurM).toFixed(2));

    // Hardening avoids incident blast radius; cyber insurance transfers residual covered risk
    const hardeningAvoidedShare = Math.min(0.62, (scoreMetrics.avgHardeningPct / 100) * 0.58);
    const insuranceTransferShare =
      scoreMetrics.riskTransferScore >= activeStandardSpec.bindingThreshold
        ? 0.28
        : scoreMetrics.riskTransferScore >= 85
        ? 0.21
        : 0.11;

    const hardeningAvoidedEurM = Number((grossExposureEurM * hardeningAvoidedShare).toFixed(2));
    const insurerTransferredEurM = Number((grossExposureEurM * insuranceTransferShare).toFixed(2));
    const netRetainedEurM = Number(
      Math.max(0.25, grossExposureEurM - hardeningAvoidedEurM - insurerTransferredEurM).toFixed(2)
    );
    const revenueSharePct = Number(((netRetainedEurM / Math.max(1, annualRevenueEurM)) * 100).toFixed(2));

    const avoidedBarPct = Math.round((hardeningAvoidedEurM / Math.max(0.1, grossExposureEurM)) * 100);
    const transferredBarPct = Math.round(
      (insurerTransferredEurM / Math.max(0.1, grossExposureEurM)) * 100
    );
    const retainedBarPct = Math.max(4, 100 - avoidedBarPct - transferredBarPct);

    return {
      sector,
      grossExposureEurM,
      hardeningAvoidedEurM,
      insurerTransferredEurM,
      netRetainedEurM,
      revenueSharePct,
      avoidedBarPct,
      transferredBarPct,
      retainedBarPct,
    };
  }, [
    selectedSector,
    annualRevenueEurM,
    activeCvssScore,
    outageHours,
    scoreMetrics.avgHardeningPct,
    scoreMetrics.riskTransferScore,
    activeStandardSpec.bindingThreshold,
  ]);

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
    const visibleIds = new Set(effectiveControls.map((c) => c.id));
    setControls((prev) =>
      prev.map((c) =>
        visibleIds.has(c.id)
          ? {
              ...c,
              baselineCoveragePct: 100.0,
              hardenedStatus: 'HARDENED',
            }
          : c
      )
    );
    setLastUpdatedZ(nowZ);
    setNotice(
      `[${nowZ}] All ${effectiveControls.length} ${activeStandardSpec.shortLabel} controls attested at 100% — Tier-1 Preferred Underwriting achieved.`
    );
  };

  const handleSimulateControlGap = () => {
    const nowZ = formatZuluTime();
    const visibleIds = new Set(effectiveControls.map((c) => c.id));
    const hardenedItems = controls.filter(
      (c) => visibleIds.has(c.id) && c.hardenedStatus === 'HARDENED' && c.id !== 'uw-edr-soc'
    );
    const chosen = hardenedItems[0] ?? controls.find((c) => visibleIds.has(c.id)) ?? controls[0];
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
      `[${nowZ}] Simulated underwriting coverage gap on "${chosen.shortLabel}" (74.0%) under ${activeStandardSpec.shortLabel} — observe immediate Risk Transfer Score impact.`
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

      {/* Insurance Standard Toggle Bar + Bespoke Underwriting Shield Visual Banner */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        <div className="xl:col-span-7 p-3.5 rounded-lg bg-slate-950/80 border border-slate-800 flex flex-col justify-between gap-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
            <span className="text-slate-200 font-semibold flex items-center gap-1.5">
              <Filter className="w-3.5 h-3.5 text-cyan-400" />
              <span>Underwriting &amp; Regulatory Standard Filter</span>
            </span>
            <span className="text-slate-400 tabular-nums">
              Binding Floor &ge; {activeStandardSpec.bindingThreshold.toFixed(1)}
            </span>
          </div>

          <div
            role="group"
            aria-label="Filter cyber insurance readiness by underwriting standard"
            className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]"
          >
            {INSURANCE_STANDARDS.map((std) => {
              const active = selectedStandard === std.id;
              return (
                <button
                  key={std.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setSelectedStandard(std.id)}
                  className={`px-3 py-1.5 rounded-md border transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-emerald-500/20 border-emerald-500/80 text-emerald-200 font-bold'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
                  }`}
                >
                  {std.shortLabel}
                </button>
              );
            })}
          </div>

          <div className="text-[11px] text-slate-400 font-mono">
            <span className="text-cyan-300 font-semibold">{activeStandardSpec.label}:</span>{' '}
            {activeStandardSpec.frameworkNote}
          </div>
        </div>

        <div className="xl:col-span-5 relative rounded-lg overflow-hidden border border-slate-800 bg-slate-950 min-h-[112px] flex items-end">
          <img
            src={cyberUnderwritingGraphic}
            alt="Anodized titanium cryptographic underwriting shield enclosing an immutable glass audit vault and optical fiber circuit traces"
            referrerPolicy="no-referrer"
            className="absolute inset-0 w-full h-full object-cover object-center opacity-85"
          />
          <div className="absolute inset-0 bg-gradient-to-r from-slate-950/92 via-slate-950/55 to-slate-950/35 pointer-events-none" />
          <div className="relative p-3.5 w-full flex items-end justify-between gap-2">
            <div>
              <div className="text-[10px] font-mono text-emerald-300 font-semibold">
                Actuarial Telemetry Attestation
              </div>
              <div className="text-xs font-bold text-slate-100 mt-0.5">
                {activeStandardSpec.label}
              </div>
            </div>
            <div className="text-right font-mono tabular-nums">
              <div className={`text-lg font-bold leading-none ${scoreMetrics.underwritingTier.color}`}>
                {scoreMetrics.riskTransferScore.toFixed(1)}
              </div>
              <div className="text-[10px] text-slate-400 mt-0.5">Score / 100</div>
            </div>
          </div>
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
              <span>Risk Transfer Score ({activeStandardSpec.shortLabel})</span>
            </span>
            <span className="text-slate-400 tabular-nums">
              Target &ge; {activeStandardSpec.bindingThreshold.toFixed(1)}
            </span>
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

      {/* Projected Revenue-at-Risk Impact Calculator (CVSS × Sector Incident Model × Underwriting Posture) */}
      <div className="p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2.5 pb-3 border-b border-slate-800">
          <div className="space-y-0.5">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
              <span className="text-rose-300 font-semibold">
                Net Retained Exposure €{revenueAtRisk.netRetainedEurM.toFixed(2)}M ({revenueAtRisk.revenueSharePct}% Rev)
              </span>
              <span aria-hidden="true">·</span>
              <span className="text-emerald-300 font-semibold">
                Mitigated / Transferred €
                {(revenueAtRisk.hardeningAvoidedEurM + revenueAtRisk.insurerTransferredEurM).toFixed(2)}M
              </span>
              <span aria-hidden="true">·</span>
              <span>{revenueAtRisk.sector.benchmarkSource}</span>
            </div>
            <h3 className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
              <Calculator className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>
                Projected Revenue-at-Risk Impact Calculator — Vulnerability Score vs. Sector Incident Cost
              </span>
            </h3>
          </div>

          <div
            role="group"
            aria-label="Select industry sector cost profile"
            className="flex flex-wrap items-center gap-1 font-mono text-[10.5px]"
          >
            {(Object.keys(SECTOR_INCIDENT_MODELS) as IndustrySectorId[]).map((secId) => (
              <button
                key={secId}
                type="button"
                onClick={() => setSelectedSector(secId)}
                className={`px-2.5 py-1 rounded border transition-colors cursor-pointer whitespace-nowrap ${
                  selectedSector === secId
                    ? 'bg-slate-800 border-cyan-500/70 text-cyan-200 font-semibold'
                    : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {secId === 'FINANCE'
                  ? 'Finance'
                  : secId === 'TELECOM'
                  ? 'Telecom'
                  : secId === 'HEALTHCARE'
                  ? 'Healthcare'
                  : 'Energy OT'}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-center">
          {/* Interactive Sliders (5 cols) */}
          <div className="xl:col-span-5 space-y-3 font-mono text-xs">
            <label className="block space-y-1">
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-slate-300">Active Vulnerability Exposure (CVSS)</span>
                <span
                  className={`font-bold tabular-nums ${
                    activeCvssScore >= 8
                      ? 'text-rose-400'
                      : activeCvssScore >= 6
                      ? 'text-amber-300'
                      : 'text-emerald-300'
                  }`}
                >
                  CVSS {activeCvssScore.toFixed(1)} / 10.0
                </span>
              </div>
              <input
                type="range"
                min={1.0}
                max={9.8}
                step={0.1}
                value={activeCvssScore}
                onChange={(e) => setActiveCvssScore(Number(e.target.value))}
                className="w-full accent-cyan-400 cursor-pointer"
              />
            </label>

            <label className="block space-y-1">
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-slate-300">Annual Protected Revenue</span>
                <span className="font-bold text-slate-100 tabular-nums">€{annualRevenueEurM}M</span>
              </div>
              <input
                type="range"
                min={50}
                max={2000}
                step={10}
                value={annualRevenueEurM}
                onChange={(e) => setAnnualRevenueEurM(Number(e.target.value))}
                className="w-full accent-emerald-400 cursor-pointer"
              />
            </label>

            <label className="block space-y-1">
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-slate-300">Simulated Incident Outage Window</span>
                <span className="font-bold text-amber-300 tabular-nums">{outageHours} Hours</span>
              </div>
              <input
                type="range"
                min={2}
                max={48}
                step={1}
                value={outageHours}
                onChange={(e) => setOutageHours(Number(e.target.value))}
                className="w-full accent-amber-400 cursor-pointer"
              />
            </label>
          </div>

          {/* Financial Breakdown & Proportional Risk Transfer Bar (7 cols) */}
          <div className="xl:col-span-7 space-y-3.5">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 font-mono tabular-nums">
              <div className="p-2.5 rounded bg-slate-900 border border-slate-800">
                <div className="text-[10px] text-slate-400">Gross Incident Risk</div>
                <div className="text-base font-bold text-slate-100 mt-0.5">
                  €{revenueAtRisk.grossExposureEurM.toFixed(2)}M
                </div>
              </div>
              <div className="p-2.5 rounded bg-slate-900 border border-slate-800">
                <div className="text-[10px] text-slate-400">Hardening Avoided</div>
                <div className="text-base font-bold text-emerald-400 mt-0.5">
                  -€{revenueAtRisk.hardeningAvoidedEurM.toFixed(2)}M
                </div>
              </div>
              <div className="p-2.5 rounded bg-slate-900 border border-slate-800">
                <div className="text-[10px] text-slate-400">Insurer Transferred</div>
                <div className="text-base font-bold text-cyan-300 mt-0.5">
                  -€{revenueAtRisk.insurerTransferredEurM.toFixed(2)}M
                </div>
              </div>
              <div className="p-2.5 rounded bg-slate-900 border border-rose-800/60">
                <div className="text-[10px] text-slate-400">Net Retained Risk</div>
                <div className="text-base font-bold text-rose-400 mt-0.5">
                  €{revenueAtRisk.netRetainedEurM.toFixed(2)}M
                </div>
              </div>
            </div>

            {/* Proportional stacked allocation bar */}
            <div className="space-y-1.5 font-mono text-[10.5px]">
              <div className="h-3.5 w-full rounded overflow-hidden bg-slate-900 border border-slate-800 flex">
                <div
                  style={{ width: `${revenueAtRisk.avoidedBarPct}%` }}
                  className="bg-emerald-500 transition-all duration-300"
                  title={`Hardening Avoided: ${revenueAtRisk.avoidedBarPct}%`}
                />
                <div
                  style={{ width: `${revenueAtRisk.transferredBarPct}%` }}
                  className="bg-cyan-500 transition-all duration-300"
                  title={`Insurer Transferred: ${revenueAtRisk.transferredBarPct}%`}
                />
                <div
                  style={{ width: `${revenueAtRisk.retainedBarPct}%` }}
                  className="bg-rose-500 transition-all duration-300"
                  title={`Net Retained Revenue-at-Risk: ${revenueAtRisk.retainedBarPct}%`}
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-slate-400 tabular-nums">
                <span className="text-emerald-300">
                  CIS/DORA Avoided ({revenueAtRisk.avoidedBarPct}%)
                </span>
                <span className="text-cyan-300">
                  {activeStandardSpec.shortLabel} Transfer ({revenueAtRisk.transferredBarPct}%)
                </span>
                <span className="text-rose-300 font-semibold">
                  Residual Balance-Sheet Risk ({revenueAtRisk.retainedBarPct}%)
                </span>
              </div>
            </div>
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
                    <div>{ctrl.activeClause}</div>
                    {ctrl.activeClause !== ctrl.cisDoraMapping && (
                      <div className="text-[10px] text-slate-500 mt-0.5">{ctrl.cisDoraMapping}</div>
                    )}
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
                    <div className="text-[10px] text-slate-500">Weight {ctrl.activeWeight}%</div>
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
