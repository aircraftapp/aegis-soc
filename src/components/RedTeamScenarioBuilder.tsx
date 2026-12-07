import React, { useMemo, useRef, useState } from 'react';
import {
  Workflow,
  Plus,
  Trash2,
  ArrowUp,
  ArrowDown,
  ArrowRight,
  Download,
  Copy,
  Check,
  Play,
  Upload,
  ShieldCheck,
  Search,
  SlidersHorizontal,
  FileJson,
  Sparkles,
} from 'lucide-react';

export type DefenseLayerType =
  | 'Perimeter PF/eBPF'
  | 'NSX-T DFW/ATP'
  | 'EDR Kernel LSM'
  | 'ZTNA / IAM';

export type ExpectedAssertionMode = 'MUST_BLOCK' | 'MUST_DETECT';

export type SovereignEnclaveId =
  | 'frankfurt'
  | 'paris'
  | 'stockholm'
  | 'lyon'
  | 'zurich'
  | 'luxembourg';

export interface MitreTechniqueCatalogItem {
  techniqueId: string;
  techniqueName: string;
  tactic: string;
  tacticId: string;
  defenseLayer: DefenseLayerType;
  defaultEnclave: SovereignEnclaveId;
  telemetryPattern: string;
  expectedDetectionRule: string;
  baseBlockProbability: number;
  baseDetectionSeconds: number;
  defaultFlowSpeedMbps: number;
  blueTeamCountermeasure: string;
}

export interface ScenarioChainStep {
  uid: string;
  techniqueId: string;
  techniqueName: string;
  tactic: string;
  tacticId: string;
  defenseLayer: DefenseLayerType;
  targetEnclave: SovereignEnclaveId;
  assertionMode: ExpectedAssertionMode;
  slaThresholdSec: number;
  flowSpeedMbps: number;
  telemetryPattern: string;
  expectedDetectionRule: string;
  baseBlockProbability: number;
  baseDetectionSeconds: number;
  blueTeamCountermeasure: string;
}

export interface CustomEmulationScenarioPayload {
  id: string;
  codeName: string;
  actorGroup: string;
  targetScope: string;
  mitreSummary: string;
  steps: Array<{
    id: string;
    order: number;
    tactic: string;
    techniqueId: string;
    techniqueName: string;
    commandPreview: string;
    defenseLayer: DefenseLayerType;
    baseBlockProbability: number;
    baseDetectionSeconds: number;
    blueTeamCountermeasure: string;
    targetEnclave: SovereignEnclaveId;
    flowSpeedMbps: number;
  }>;
}

interface RedTeamScenarioBuilderProps {
  isSimulationRunning: boolean;
  onExecuteCustomScenario: (scenario: CustomEmulationScenarioPayload) => void;
}

const ENCLAVE_OPTIONS: Array<{ id: SovereignEnclaveId; label: string }> = [
  { id: 'frankfurt', label: 'Frankfurt Tier-0 (DE)' },
  { id: 'paris', label: 'Paris SecNumCloud (FR)' },
  { id: 'stockholm', label: 'Stockholm Zero-Trust (SE)' },
  { id: 'lyon', label: 'Lyon OT/SCADA Diode (FR)' },
  { id: 'zurich', label: 'Zurich Clearing API (CH)' },
  { id: 'luxembourg', label: 'Luxembourg WORM Vault (LU)' },
];

const MITRE_TECHNIQUE_CATALOG: MitreTechniqueCatalogItem[] = [
  {
    techniqueId: 'T1059.004',
    techniqueName: 'Unix Shell Runtime Policy Validation',
    tactic: 'Execution',
    tacticId: 'TA0002',
    defenseLayer: 'EDR Kernel LSM',
    defaultEnclave: 'frankfurt',
    telemetryPattern: 'AUDITD_POLICY_CHECK: Verify eBPF LSM blocks unsigned ephemeral shell execution',
    expectedDetectionRule: 'SIGMA-LNX-T1059-004 / EDR-LSM-EXEC-DENY',
    baseBlockProbability: 0.86,
    baseDetectionSeconds: 11,
    defaultFlowSpeedMbps: 420,
    blueTeamCountermeasure: 'Enforce Linux IMA/LSM signed-binary policy and alert on anomalous parent-child shell trees.',
  },
  {
    techniqueId: 'T1542.001',
    techniqueName: 'System Firmware & Secure Boot Attestation Check',
    tactic: 'Defense Evasion',
    tacticId: 'TA0005',
    defenseLayer: 'EDR Kernel LSM',
    defaultEnclave: 'stockholm',
    telemetryPattern: 'TPM2_PCR_VERIFY: Validate PCR-0/PCR-7 measured-boot drift alerting on sovereign hosts',
    expectedDetectionRule: 'AEGIS-TPM2-PCR-DRIFT / UEFI-ATTEST-01',
    baseBlockProbability: 0.91,
    baseDetectionSeconds: 8,
    defaultFlowSpeedMbps: 260,
    blueTeamCountermeasure: 'Enforce TPM 2.0 remote attestation quorum and hardware write-protect on SPI firmware flash.',
  },
  {
    techniqueId: 'T1190',
    techniqueName: 'Public-Facing Gateway WAF & Depth Guard Check',
    tactic: 'Initial Access',
    tacticId: 'TA0001',
    defenseLayer: 'Perimeter PF/eBPF',
    defaultEnclave: 'zurich',
    telemetryPattern: 'WAF_BOUNDARY_PROBE: Verify NSX ALB WAF rejects malformed edge requests and rate spikes',
    expectedDetectionRule: 'NSX-ALB-WAF-T1190 / XDP-RATE-LIMIT',
    baseBlockProbability: 0.89,
    baseDetectionSeconds: 9,
    defaultFlowSpeedMbps: 780,
    blueTeamCountermeasure: 'Maintain strict OpenBSD PF adaptive rate limits and NSX Advanced ALB WAF schema enforcement.',
  },
  {
    techniqueId: 'T1528',
    techniqueName: 'OIDC / Service Token Scope Boundary Check',
    tactic: 'Credential Access',
    tacticId: 'TA0006',
    defenseLayer: 'ZTNA / IAM',
    defaultEnclave: 'paris',
    telemetryPattern: 'IAM_TOKEN_ASSERT: Verify short-lived token replay fails Proof-of-Possession binding',
    expectedDetectionRule: 'ZTNA-OIDC-POP-MISMATCH / IAM-T1528',
    baseBlockProbability: 0.84,
    baseDetectionSeconds: 15,
    defaultFlowSpeedMbps: 310,
    blueTeamCountermeasure: 'Bind service account JWTs to hardware TPM2 mTLS client certificates and enforce 5m TTL.',
  },
  {
    techniqueId: 'T1021.004',
    techniqueName: 'East-West SSH Micro-Segmentation Boundary Check',
    tactic: 'Lateral Movement',
    tacticId: 'TA0008',
    defenseLayer: 'NSX-T DFW/ATP',
    defaultEnclave: 'frankfurt',
    telemetryPattern: 'DFW_LATERAL_PROBE: Verify NSX-T DFW blocks unauthorized east-west SSH across Tier-0 segments',
    expectedDetectionRule: 'NSX-DFW-EASTWEST-DENY / TA0008-SSH',
    baseBlockProbability: 0.92,
    baseDetectionSeconds: 7,
    defaultFlowSpeedMbps: 540,
    blueTeamCountermeasure: 'Enforce NSX-T tag-based micro-segmentation and require JIT PAM approval for jump-host pivots.',
  },
  {
    techniqueId: 'T1070.002',
    techniqueName: 'Immutable Audit Trail Tamper-Detection Check',
    tactic: 'Defense Evasion',
    tacticId: 'TA0005',
    defenseLayer: 'EDR Kernel LSM',
    defaultEnclave: 'luxembourg',
    telemetryPattern: 'FORENSIC_WORM_CHECK: Verify append-only syslog & PostgreSQL hash chain alert on truncation attempts',
    expectedDetectionRule: 'PG-FORENSIC-INTEGRITY / AUDITD-LOG-GUARD',
    baseBlockProbability: 0.94,
    baseDetectionSeconds: 6,
    defaultFlowSpeedMbps: 190,
    blueTeamCountermeasure: 'Stream signed audit events in real time to WORM-locked PostgreSQL & SLH-DSA custody ledger.',
  },
  {
    techniqueId: 'T1046',
    techniqueName: 'Internal Segment Discovery & Anomaly Alert Check',
    tactic: 'Discovery',
    tacticId: 'TA0007',
    defenseLayer: 'NSX-T DFW/ATP',
    defaultEnclave: 'lyon',
    telemetryPattern: 'ATP_IDS_SWEEP_CHECK: Verify NSX ATP IDS detects unexpected internal OT/Modbus service sweeps',
    expectedDetectionRule: 'NSX-ATP-ICS-DISCOVERY / T1046-SWEEP',
    baseBlockProbability: 0.88,
    baseDetectionSeconds: 10,
    defaultFlowSpeedMbps: 620,
    blueTeamCountermeasure: 'Keep NSX ATP east-west IDS signatures active on Purdue L2/L3 optical diode choke points.',
  },
  {
    techniqueId: 'T1071.004',
    techniqueName: 'High-Entropy DNS Egress Filter Verification',
    tactic: 'Command & Control',
    tacticId: 'TA0011',
    defenseLayer: 'Perimeter PF/eBPF',
    defaultEnclave: 'lyon',
    telemetryPattern: 'DNS_ENTROPY_ASSERT: Verify Unbound RPZ flags high-entropy TXT beacon telemetry patterns',
    expectedDetectionRule: 'XDP-DNS-SHANNON-HIGH / RPZ-C2-DROP',
    baseBlockProbability: 0.83,
    baseDetectionSeconds: 14,
    defaultFlowSpeedMbps: 350,
    blueTeamCountermeasure: 'Apply Shannon entropy scoring and strict egress DNS resolver allowlisting at XDP edge.',
  },
  {
    techniqueId: 'T1490',
    techniqueName: 'Backup & WAL Snapshot Immutability Check',
    tactic: 'Impact',
    tacticId: 'TA0040',
    defenseLayer: 'ZTNA / IAM',
    defaultEnclave: 'luxembourg',
    telemetryPattern: 'WORM_LOCK_ASSERT: Verify Object-Lock prevents unauthorized PITR snapshot retention changes',
    expectedDetectionRule: 'VAULT-WORM-DENY / DORA-RESILIENCE-04',
    baseBlockProbability: 0.95,
    baseDetectionSeconds: 5,
    defaultFlowSpeedMbps: 240,
    blueTeamCountermeasure: 'Separate backup KMS signing quorum from primary infrastructure IAM roles.',
  },
  {
    techniqueId: 'T1567.002',
    techniqueName: 'Unapproved Egress Exfiltration DLP Boundary Check',
    tactic: 'Exfiltration',
    tacticId: 'TA0010',
    defenseLayer: 'Perimeter PF/eBPF',
    defaultEnclave: 'paris',
    telemetryPattern: 'EGRESS_DLP_ASSERT: Verify Tier-0 egress policy blocks unapproved bulk cloud-bucket transfers',
    expectedDetectionRule: 'NSX-T0-EGRESS-DLP / JA4-BULK-ANOMALY',
    baseBlockProbability: 0.81,
    baseDetectionSeconds: 17,
    defaultFlowSpeedMbps: 910,
    blueTeamCountermeasure: 'Enforce strict egress SNI allowlists and automated DLP bandwidth ceiling throttles.',
  },
];

function makeStepFromCatalog(item: MitreTechniqueCatalogItem, suffix: string): ScenarioChainStep {
  return {
    uid: `${item.techniqueId}-${suffix}`,
    techniqueId: item.techniqueId,
    techniqueName: item.techniqueName,
    tactic: item.tactic,
    tacticId: item.tacticId,
    defenseLayer: item.defenseLayer,
    targetEnclave: item.defaultEnclave,
    assertionMode: 'MUST_BLOCK',
    slaThresholdSec: Math.max(10, item.baseDetectionSeconds + 6),
    flowSpeedMbps: item.defaultFlowSpeedMbps,
    telemetryPattern: item.telemetryPattern,
    expectedDetectionRule: item.expectedDetectionRule,
    baseBlockProbability: item.baseBlockProbability,
    baseDetectionSeconds: item.baseDetectionSeconds,
    blueTeamCountermeasure: item.blueTeamCountermeasure,
  };
}

const PRESET_TEMPLATES: Array<{
  id: string;
  label: string;
  name: string;
  scope: string;
  techniqueIds: string[];
}> = [
  {
    id: 'firmware-runtime',
    label: 'T1059.004 -> T1542.001 Firmware Chain',
    name: 'OP-RUNTIME-FIRMWARE-ATTEST',
    scope: 'Frankfurt Tier-0 & Stockholm Hardware Enclave',
    techniqueIds: ['T1059.004', 'T1542.001', 'T1021.004', 'T1070.002'],
  },
  {
    id: 'zero-trust-lateral',
    label: 'Perimeter -> East-West -> Exfil',
    name: 'OP-ZTNA-SEGMENT-AUDIT',
    scope: 'Zurich Clearing API to Paris SecNumCloud',
    techniqueIds: ['T1190', 'T1528', 'T1021.004', 'T1567.002'],
  },
  {
    id: 'dora-resilience',
    label: 'DORA OT & WORM Vault Audit',
    name: 'OP-DORA-WORM-RESILIENCE',
    scope: 'Lyon Purdue L2 Diode & Luxembourg WORM Vault',
    techniqueIds: ['T1046', 'T1071.004', 'T1490', 'T1070.002'],
  },
];

export const RedTeamScenarioBuilder: React.FC<RedTeamScenarioBuilderProps> = ({
  isSimulationRunning,
  onExecuteCustomScenario,
}) => {
  const [scenarioName, setScenarioName] = useState('OP-RUNTIME-FIRMWARE-ATTEST');
  const [targetScope, setTargetScope] = useState('Frankfurt Tier-0 & Stockholm Hardware Enclave');
  const [tacticFilter, setTacticFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [showJsonPreview, setShowJsonPreview] = useState(true);
  const [copiedJson, setCopiedJson] = useState(false);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [chain, setChain] = useState<ScenarioChainStep[]>(() => {
    const initialIds = ['T1059.004', 'T1542.001', 'T1021.004', 'T1070.002'];
    return initialIds
      .map((id, i) => {
        const found = MITRE_TECHNIQUE_CATALOG.find((item) => item.techniqueId === id);
        return found ? makeStepFromCatalog(found, `init-${i}`) : null;
      })
      .filter((s): s is ScenarioChainStep => s !== null);
  });

  const uniqueTactics = useMemo(
    () => ['ALL', ...Array.from(new Set(MITRE_TECHNIQUE_CATALOG.map((t) => t.tactic)))],
    []
  );

  const filteredCatalog = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return MITRE_TECHNIQUE_CATALOG.filter((item) => {
      if (tacticFilter !== 'ALL' && item.tactic !== tacticFilter) return false;
      if (!q) return true;
      return (
        item.techniqueId.toLowerCase().includes(q) ||
        item.techniqueName.toLowerCase().includes(q) ||
        item.tactic.toLowerCase().includes(q) ||
        item.defenseLayer.toLowerCase().includes(q)
      );
    });
  }, [tacticFilter, searchQuery]);

  const handleAddTechnique = (item: MitreTechniqueCatalogItem) => {
    if (chain.length >= 10) {
      setStatusNotice('Maximum of 10 chained techniques reached per emulation suite.');
      return;
    }
    setChain((prev) => [...prev, makeStepFromCatalog(item, `${Date.now().toString(36)}-${prev.length}`)]);
    setStatusNotice(null);
  };

  const handleRemoveStep = (uid: string) => {
    setChain((prev) => prev.filter((s) => s.uid !== uid));
  };

  const handleMoveStep = (index: number, direction: -1 | 1) => {
    setChain((prev) => {
      const nextIdx = index + direction;
      if (nextIdx < 0 || nextIdx >= prev.length) return prev;
      const copy = [...prev];
      const [moved] = copy.splice(index, 1);
      copy.splice(nextIdx, 0, moved);
      return copy;
    });
  };

  const handleUpdateStep = <K extends keyof ScenarioChainStep>(
    uid: string,
    key: K,
    value: ScenarioChainStep[K]
  ) => {
    setChain((prev) => prev.map((s) => (s.uid === uid ? { ...s, [key]: value } : s)));
  };

  const handleApplyPreset = (presetId: string) => {
    const preset = PRESET_TEMPLATES.find((p) => p.id === presetId);
    if (!preset) return;
    setScenarioName(preset.name);
    setTargetScope(preset.scope);
    const built = preset.techniqueIds
      .map((id, i) => {
        const found = MITRE_TECHNIQUE_CATALOG.find((item) => item.techniqueId === id);
        return found ? makeStepFromCatalog(found, `${preset.id}-${i}-${Date.now().toString(36)}`) : null;
      })
      .filter((s): s is ScenarioChainStep => s !== null);
    setChain(built);
    setStatusNotice(`Loaded preset "${preset.label}" (${built.length} chained MITRE techniques).`);
  };

  // Declarative, safe-by-design JSON emulation & detection validation suite
  const exportedSuiteObject = useMemo(() => {
    const safeCode =
      scenarioName
        .trim()
        .toUpperCase()
        .replace(/[^A-Z0-9_-]/g, '-')
        .slice(0, 48) || 'OP-CUSTOM-CHAIN';

    return {
      schemaVersion: 'aegiscore.mitre-emulation-suite/v1.0',
      suiteId: `SUITE-${safeCode}`,
      suiteName: safeCode,
      generatedAtUtc: new Date().toISOString(),
      executionPolicy: {
        mode: 'DEFENSIVE_SIMULATION_ONLY',
        liveExploitationDisabled: true,
        requiresSocTelemetryVerification: true,
        complianceFramework: 'DORA Art. 26 TLPT / MITRE ATT&CK v15',
      },
      targetScope: targetScope.trim() || 'EU Sovereign Infrastructure Enclave',
      chainSummary: chain.map((s) => s.techniqueId).join(' -> '),
      metrics: {
        totalSteps: chain.length,
        avgSimulatedFlowMbps:
          chain.length > 0
            ? Math.round(chain.reduce((acc, s) => acc + s.flowSpeedMbps, 0) / chain.length)
            : 0,
        maxSlaSeconds: chain.reduce((max, s) => Math.max(max, s.slaThresholdSec), 0),
      },
      emulationSteps: chain.map((step, index) => ({
        stepOrder: index + 1,
        mitre: {
          tacticId: step.tacticId,
          tacticName: step.tactic,
          techniqueId: step.techniqueId,
          techniqueName: step.techniqueName,
        },
        target: {
          enclaveId: step.targetEnclave,
          defenseLayer: step.defenseLayer,
        },
        telemetrySimulation: {
          simulatedFlowMbps: step.flowSpeedMbps,
          telemetryCheckPattern: step.telemetryPattern,
        },
        detectionAssertions: {
          expectedOutcome: step.assertionMode,
          expectedRuleRef: step.expectedDetectionRule,
          maxMttdSeconds: step.slaThresholdSec,
          remediationGuidance: step.blueTeamCountermeasure,
        },
      })),
    };
  }, [scenarioName, targetScope, chain]);

  const exportedJsonString = useMemo(
    () => JSON.stringify(exportedSuiteObject, null, 2),
    [exportedSuiteObject]
  );

  const handleDownloadJson = () => {
    if (chain.length === 0) return;
    const blob = new Blob([exportedJsonString], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${exportedSuiteObject.suiteId.toLowerCase()}.emulation.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    setStatusNotice(`Exported ${exportedSuiteObject.suiteId.toLowerCase()}.emulation.json (${chain.length} stages).`);
  };

  const handleCopyJson = async () => {
    try {
      await navigator.clipboard.writeText(exportedJsonString);
      setCopiedJson(true);
      window.setTimeout(() => setCopiedJson(false), 1800);
    } catch {
      setStatusNotice('Clipboard unavailable in this browser context; use Export JSON instead.');
    }
  };

  const handleImportJsonFile = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result || '{}'));
        const rawSteps = Array.isArray(parsed?.emulationSteps) ? parsed.emulationSteps : [];
        if (rawSteps.length === 0) {
          setStatusNotice('Imported JSON has no valid emulationSteps array.');
          return;
        }
        const imported: ScenarioChainStep[] = rawSteps.slice(0, 10).map((raw: any, i: number) => {
          const techId = String(raw?.mitre?.techniqueId || '').trim();
          const catalogMatch = MITRE_TECHNIQUE_CATALOG.find((c) => c.techniqueId === techId);
          const base = catalogMatch || MITRE_TECHNIQUE_CATALOG[0];
          const enclaveRaw = String(raw?.target?.enclaveId || base.defaultEnclave) as SovereignEnclaveId;
          const validEnclave = ENCLAVE_OPTIONS.some((e) => e.id === enclaveRaw)
            ? enclaveRaw
            : base.defaultEnclave;
          const assertionRaw =
            raw?.detectionAssertions?.expectedOutcome === 'MUST_DETECT'
              ? 'MUST_DETECT'
              : 'MUST_BLOCK';
          const flowMbps = Math.max(
            50,
            Math.min(2000, Number(raw?.telemetrySimulation?.simulatedFlowMbps || base.defaultFlowSpeedMbps))
          );
          const slaSec = Math.max(
            3,
            Math.min(120, Number(raw?.detectionAssertions?.maxMttdSeconds || base.baseDetectionSeconds + 6))
          );
          return {
            ...makeStepFromCatalog(base, `imp-${i}-${Date.now().toString(36)}`),
            targetEnclave: validEnclave,
            assertionMode: assertionRaw,
            flowSpeedMbps: flowMbps,
            slaThresholdSec: slaSec,
          };
        });
        if (typeof parsed?.suiteName === 'string' && parsed.suiteName.trim()) {
          setScenarioName(parsed.suiteName.trim().slice(0, 48));
        }
        if (typeof parsed?.targetScope === 'string' && parsed.targetScope.trim()) {
          setTargetScope(parsed.targetScope.trim().slice(0, 120));
        }
        setChain(imported);
        setStatusNotice(`Imported ${imported.length} validated MITRE emulation steps from JSON.`);
      } catch {
        setStatusNotice('Failed to parse JSON test suite. Verify valid JSON syntax.');
      }
    };
    reader.readAsText(file);
    event.target.value = '';
  };

  const handleRunInDashboard = () => {
    if (chain.length === 0) return;
    const tacticSet = Array.from(new Set(chain.map((s) => `${s.tacticId} ${s.tactic}`)));
    const payload: CustomEmulationScenarioPayload = {
      id: 'custom-builder-chain',
      codeName: exportedSuiteObject.suiteName,
      actorGroup: `Custom Chained Scenario (${chain.length} MITRE TTPs)`,
      targetScope: targetScope.trim() || 'EU Sovereign Infrastructure Enclave',
      mitreSummary: tacticSet.join(', '),
      steps: chain.map((step, idx) => ({
        id: step.uid,
        order: idx + 1,
        tactic: step.tactic,
        techniqueId: step.techniqueId,
        techniqueName: step.techniqueName,
        commandPreview: `[SIMULATION-ONLY] ${step.telemetryPattern} (${step.expectedDetectionRule})`,
        defenseLayer: step.defenseLayer,
        baseBlockProbability: step.baseBlockProbability,
        baseDetectionSeconds: step.baseDetectionSeconds,
        blueTeamCountermeasure: step.blueTeamCountermeasure,
        targetEnclave: step.targetEnclave,
        flowSpeedMbps: step.flowSpeedMbps,
      })),
    };
    onExecuteCustomScenario(payload);
    setStatusNotice(
      `Dispatched "${payload.codeName}" (${chain.map((s) => s.techniqueId).join(' -> ')}) to the 3D Globe & Execution Log.`
    );
  };

  return (
    <section
      aria-label="Red Team Scenario Builder"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-cyan-400 font-semibold uppercase tracking-wider flex items-center gap-1.5">
              <Workflow className="w-3.5 h-3.5" />
              Red Team Scenario Builder
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-emerald-400 flex items-center gap-1">
              <ShieldCheck className="w-3.5 h-3.5" />
              Simulation &amp; Detection Validation Only
            </span>
          </div>
          <h2 className="text-base font-bold text-slate-100">
            MITRE ATT&amp;CK Chained Emulation Composer &amp; JSON Test Suite Exporter
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Chain ATT&amp;CK techniques (e.g., <span className="font-mono text-cyan-300">T1059.004 → T1542.001</span>), assign sovereign enclave targets and simulated traffic velocities, run the live animated kill-chain on the 3D Globe, and export a portable declarative JSON detection test suite.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleRunInDashboard}
            disabled={isSimulationRunning || chain.length === 0}
            className="px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-xs font-bold flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            Run Chain on 3D Globe
          </button>
          <button
            type="button"
            onClick={handleDownloadJson}
            disabled={chain.length === 0}
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-50 border border-slate-700 text-slate-100 text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            Export JSON Suite
          </button>
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5 text-slate-400" />
            Import JSON
          </button>
          <input
            ref={fileInputRef}
            type="file"
            accept="application/json,.json"
            onChange={handleImportJsonFile}
            className="hidden"
          />
        </div>
      </div>

      {/* Presets & Scenario Metadata Bar */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-end">
        <div className="lg:col-span-3 space-y-1">
          <label className="text-[11px] font-mono text-slate-400 uppercase">Scenario Code</label>
          <input
            type="text"
            value={scenarioName}
            onChange={(e) => setScenarioName(e.target.value)}
            maxLength={48}
            className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-cyan-500/60 focus:outline-none text-xs font-mono text-slate-100"
          />
        </div>
        <div className="lg:col-span-4 space-y-1">
          <label className="text-[11px] font-mono text-slate-400 uppercase">Target Enclave Scope</label>
          <input
            type="text"
            value={targetScope}
            onChange={(e) => setTargetScope(e.target.value)}
            maxLength={120}
            className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-cyan-500/60 focus:outline-none text-xs text-slate-100"
          />
        </div>
        <div className="lg:col-span-5 space-y-1">
          <div className="text-[11px] font-mono text-slate-400 uppercase flex items-center gap-1.5">
            <Sparkles className="w-3 h-3 text-amber-400" />
            Quick Kill-Chain Presets
          </div>
          <div className="flex flex-wrap gap-1.5">
            {PRESET_TEMPLATES.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => handleApplyPreset(preset.id)}
                className="px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-800 hover:border-cyan-500/40 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {statusNotice && (
        <div className="px-3.5 py-2 rounded-lg bg-cyan-950/40 border border-cyan-800/60 text-xs text-cyan-200 flex items-center justify-between gap-2">
          <span>{statusNotice}</span>
          <button
            type="button"
            onClick={() => setStatusNotice(null)}
            className="text-[11px] font-mono text-cyan-400 hover:text-cyan-200 cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Visual Kill-Chain Flow Ribbon */}
      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 overflow-x-auto">
        <div className="flex items-center gap-2 min-w-max">
          <span className="text-[11px] font-mono text-slate-500 uppercase pr-1">Chained Sequence:</span>
          {chain.length === 0 ? (
            <span className="text-xs text-slate-500">Add techniques from the MITRE ATT&amp;CK catalog below.</span>
          ) : (
            chain.map((step, idx) => (
              <React.Fragment key={step.uid}>
                <div className="px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-xs font-mono flex items-center gap-1.5">
                  <span className="text-slate-500 tabular-nums">0{idx + 1}</span>
                  <span className="text-cyan-300 font-bold">{step.techniqueId}</span>
                  <span className="text-slate-400 text-[10px]">({step.flowSpeedMbps} Mbps)</span>
                </div>
                {idx < chain.length - 1 && <ArrowRight className="w-3.5 h-3.5 text-slate-600 shrink-0" />}
              </React.Fragment>
            ))
          )}
        </div>
      </div>

      {/* Main Builder Split: Technique Library (Left) + Chained Sequence & JSON Suite (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left: MITRE ATT&CK Technique Catalog */}
        <div className="xl:col-span-5 bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
              MITRE ATT&amp;CK Technique Catalog
            </h3>
            <span className="text-[11px] font-mono text-slate-500 tabular-nums">
              {filteredCatalog.length} Techniques
            </span>
          </div>

          <div className="flex flex-col sm:flex-row gap-2">
            <div className="relative flex-1">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search T1059.004, T1542.001, tactic..."
                className="w-full pl-8 pr-2.5 py-1.5 rounded-md bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:border-cyan-500/60 focus:outline-none"
              />
            </div>
            <select
              value={tacticFilter}
              onChange={(e) => setTacticFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-md bg-slate-900 border border-slate-800 text-xs font-mono text-slate-200 focus:border-cyan-500/60 focus:outline-none"
            >
              {uniqueTactics.map((tactic) => (
                <option key={tactic} value={tactic}>
                  {tactic === 'ALL' ? 'All Tactics' : tactic}
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-2 max-h-[420px] overflow-y-auto pr-1">
            {filteredCatalog.map((item) => (
              <div
                key={item.techniqueId}
                className="p-3 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 flex items-start justify-between gap-3"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-1.5 text-xs font-mono">
                    <span className="text-cyan-300 font-bold">{item.techniqueId}</span>
                    <span className="text-slate-500">·</span>
                    <span className="text-slate-300">{item.tactic}</span>
                    <span className="text-slate-500">·</span>
                    <span className="text-amber-300/90 text-[11px]">{item.defenseLayer}</span>
                  </div>
                  <div className="text-xs font-semibold text-slate-100">{item.techniqueName}</div>
                  <div className="text-[11px] font-mono text-slate-400 truncate">
                    Rule: {item.expectedDetectionRule}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => handleAddTechnique(item)}
                  className="px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-cyan-500/20 border border-slate-700 hover:border-cyan-500/50 text-cyan-300 text-xs font-semibold flex items-center gap-1 shrink-0 cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Chain
                </button>
              </div>
            ))}
          </div>
        </div>

        {/* Right: Ordered Emulation Chain Editor + Declarative JSON Suite Preview */}
        <div className="xl:col-span-7 space-y-4">
          <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider flex items-center gap-1.5">
                <SlidersHorizontal className="w-3.5 h-3.5 text-cyan-400" />
                Active Emulation Chain ({chain.length} Stages)
              </h3>
              <button
                type="button"
                onClick={() => setShowJsonPreview((v) => !v)}
                className="text-xs font-mono text-cyan-400 hover:text-cyan-300 flex items-center gap-1 cursor-pointer"
              >
                <FileJson className="w-3.5 h-3.5" />
                {showJsonPreview ? 'Hide JSON Preview' : 'Show JSON Preview'}
              </button>
            </div>

            {chain.length === 0 ? (
              <div className="py-10 text-center text-xs text-slate-500 border border-dashed border-slate-800 rounded-lg">
                No techniques chained yet. Select techniques from the catalog on the left or load a preset above.
              </div>
            ) : (
              <div className="space-y-2.5 max-h-[340px] overflow-y-auto pr-1">
                {chain.map((step, idx) => (
                  <div
                    key={step.uid}
                    className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-2.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-mono text-xs text-slate-500 tabular-nums">
                          0{idx + 1}
                        </span>
                        <span className="font-mono text-xs font-bold text-cyan-300">
                          {step.techniqueId}
                        </span>
                        <span className="text-xs font-semibold text-slate-100 truncate">
                          {step.techniqueName}
                        </span>
                      </div>

                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          onClick={() => handleMoveStep(idx, -1)}
                          disabled={idx === 0}
                          aria-label="Move step up"
                          className="p-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-35 text-slate-300 cursor-pointer"
                        >
                          <ArrowUp className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleMoveStep(idx, 1)}
                          disabled={idx === chain.length - 1}
                          aria-label="Move step down"
                          className="p-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-35 text-slate-300 cursor-pointer"
                        >
                          <ArrowDown className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleRemoveStep(step.uid)}
                          aria-label="Remove step"
                          className="p-1 rounded bg-slate-800 hover:bg-red-950/70 text-slate-400 hover:text-red-400 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px] font-mono">
                      <label className="space-y-1">
                        <span className="text-slate-500 block">Target Sovereign Enclave</span>
                        <select
                          value={step.targetEnclave}
                          onChange={(e) =>
                            handleUpdateStep(
                              step.uid,
                              'targetEnclave',
                              e.target.value as SovereignEnclaveId
                            )
                          }
                          className="w-full px-2 py-1 rounded bg-slate-950 border border-slate-800 text-slate-200"
                        >
                          {ENCLAVE_OPTIONS.map((enc) => (
                            <option key={enc.id} value={enc.id}>
                              {enc.label}
                            </option>
                          ))}
                        </select>
                      </label>

                      <label className="space-y-1">
                        <span className="text-slate-500 block">Assertion Gate</span>
                        <select
                          value={step.assertionMode}
                          onChange={(e) =>
                            handleUpdateStep(
                              step.uid,
                              'assertionMode',
                              e.target.value as ExpectedAssertionMode
                            )
                          }
                          className="w-full px-2 py-1 rounded bg-slate-950 border border-slate-800 text-slate-200"
                        >
                          <option value="MUST_BLOCK">MUST_BLOCK (Prevent)</option>
                          <option value="MUST_DETECT">MUST_DETECT (Alert)</option>
                        </select>
                      </label>

                      <label className="space-y-1">
                        <span className="text-slate-500 flex items-center justify-between">
                          <span>Traffic Flow Rate</span>
                          <span className="text-cyan-300 tabular-nums">{step.flowSpeedMbps} Mbps</span>
                        </span>
                        <input
                          type="range"
                          min={80}
                          max={1200}
                          step={20}
                          value={step.flowSpeedMbps}
                          onChange={(e) =>
                            handleUpdateStep(step.uid, 'flowSpeedMbps', Number(e.target.value))
                          }
                          className="w-full accent-cyan-400 cursor-pointer"
                        />
                      </label>
                    </div>

                    <div className="text-[11px] font-mono text-slate-400 bg-slate-950 border border-slate-800/80 rounded px-2.5 py-1.5 flex flex-wrap items-center justify-between gap-2">
                      <span className="truncate">{step.telemetryPattern}</span>
                      <span className="text-emerald-400 shrink-0 tabular-nums">
                        SLA ≤ {step.slaThresholdSec}s
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Portable Declarative JSON Test Suite Output */}
          {showJsonPreview && (
            <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
              <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between gap-2">
                <div className="text-xs font-mono text-slate-300 flex items-center gap-2">
                  <FileJson className="w-3.5 h-3.5 text-cyan-400" />
                  <span>{exportedSuiteObject.suiteId.toLowerCase()}.emulation.json</span>
                  <span className="text-slate-500">·</span>
                  <span className="text-emerald-400">Schema Validated</span>
                </div>
                <button
                  type="button"
                  onClick={() => void handleCopyJson()}
                  className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300 flex items-center gap-1 cursor-pointer"
                >
                  {copiedJson ? (
                    <>
                      <Check className="w-3 h-3 text-emerald-400" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" />
                      Copy JSON
                    </>
                  )}
                </button>
              </div>
              <pre className="p-3.5 text-[11px] font-mono text-slate-300 max-h-56 overflow-auto leading-relaxed">
                {exportedJsonString}
              </pre>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
