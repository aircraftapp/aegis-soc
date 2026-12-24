import React, { useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  Code2,
  GripVertical,
  Layers,
  Play,
  Plus,
  Radio,
  Rocket,
  RotateCcw,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Trash2,
  Workflow,
  Zap,
} from 'lucide-react';
import { SoarPlaybook, SoarPlaybookStep } from '../types/security';
import { ArtexControlId } from '../utils/artexDefenseFramework';

export interface WorkflowPaletteBlock {
  templateId: string;
  kind: 'primitive' | 'artex_control';
  title: string;
  subtitle: string;
  phase: SoarPlaybookStep['phase'];
  targetPlatform: string;
  executionType: SoarPlaybookStep['executionType'];
  artexControlId?: ArtexControlId;
  artexCategory?: 'Boundary Defense' | 'Runtime Containment' | 'Internal Segmentation' | 'Cryptographic Custody';
  mitreTechnique: string;
  estimatedSeconds: number;
  parameterLabel: string;
  defaultParameter: string;
  commandTemplate: string; // Uses {{target}}
  expectedOutcome: string;
  rollbackTemplate: string; // Uses {{target}}
}

export interface ChainedWorkflowNode {
  instanceId: string;
  templateId: string;
  kind: 'primitive' | 'artex_control';
  title: string;
  phase: SoarPlaybookStep['phase'];
  targetPlatform: string;
  executionType: SoarPlaybookStep['executionType'];
  artexControlId?: ArtexControlId;
  artexCategory?: string;
  mitreTechnique: string;
  estimatedSeconds: number;
  parameterLabel: string;
  parameterValue: string;
  commandTemplate: string;
  expectedOutcome: string;
  rollbackTemplate: string;
}

const WORKFLOW_PALETTE: WorkflowPaletteBlock[] = [
  // ARTEX Framework Controls (DC-01 to DC-06)
  {
    templateId: 'artex-dc-01',
    kind: 'artex_control',
    title: 'ARTEX-DC-01 · Perimeter Stateful Ingress Guard',
    subtitle: 'Boundary Defense · SYN-proxy & volumetric rate limiting',
    phase: 'Containment',
    targetPlatform: 'OpenBSD PF / SmartNIC XDP',
    executionType: 'Automated',
    artexControlId: 'ARTEX-DC-01',
    artexCategory: 'Boundary Defense',
    mitreTechnique: 'T1498.001',
    estimatedSeconds: 1.4,
    parameterLabel: 'Target Subnet / Offender IP',
    defaultParameter: '198.51.100.187/32',
    commandTemplate: 'pfctl -t <bruteforce> -T add {{target}} && pfctl -f /etc/pf.conf',
    expectedOutcome: 'Stateful ingress drops malicious SYN burst at wire speed with zero state-table exhaustion.',
    rollbackTemplate: 'pfctl -t <bruteforce> -T delete {{target}}',
  },
  {
    templateId: 'artex-dc-02',
    kind: 'artex_control',
    title: 'ARTEX-DC-02 · Kernel Runtime Execution Containment',
    subtitle: 'Runtime Containment · eBPF LSM memfd/ptrace kill & cgroup freeze',
    phase: 'Eradication',
    targetPlatform: 'Linux eBPF LSM / EDR',
    executionType: 'Automated',
    artexControlId: 'ARTEX-DC-02',
    artexCategory: 'Runtime Containment',
    mitreTechnique: 'T1055.008',
    estimatedSeconds: 1.6,
    parameterLabel: 'Target Host / Process Scope',
    defaultParameter: 'prod-k8s-worker-04:pid-49102',
    commandTemplate: 'aegis-edr-ctl isolate --target {{target}} --block-memfd --freeze-cgroup',
    expectedOutcome: 'Anonymous in-memory payload terminated and compromised workload frozen in isolated cgroup.',
    rollbackTemplate: 'aegis-edr-ctl unfreeze --target {{target}}',
  },
  {
    templateId: 'artex-dc-03',
    kind: 'artex_control',
    title: 'ARTEX-DC-03 · C2 Beaconing & Egress Exfiltration Sinkhole',
    subtitle: 'Internal Segmentation · PAN-OS DAG & RPZ DNS sinkhole',
    phase: 'Containment',
    targetPlatform: 'Palo Alto PAN-OS / DNS RPZ',
    executionType: 'Automated',
    artexControlId: 'ARTEX-DC-03',
    artexCategory: 'Internal Segmentation',
    mitreTechnique: 'T1071.001',
    estimatedSeconds: 2.1,
    parameterLabel: 'C2 Domain / Egress IP',
    defaultParameter: 'c2-relay.dark-edge.invalid',
    commandTemplate: 'panos-dag-register --tag artex-c2-drop --indicator {{target}} && rpz-sinkhole add {{target}}',
    expectedOutcome: 'All outbound C2 channels and covert DNS/TLS exfiltration routes severed across enclaves.',
    rollbackTemplate: 'panos-dag-unregister --tag artex-c2-drop --indicator {{target}}',
  },
  {
    templateId: 'artex-dc-04',
    kind: 'artex_control',
    title: 'ARTEX-DC-04 · Open-Source HSM (Nitrokey NetHSM / CrypTech) Tamper Isolation & HA Quorum',
    subtitle: 'Cryptographic Custody · VLAN-9 NTLS allowlist & slot failover',
    phase: 'Containment',
    targetPlatform: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) (EU-PQC-HA01)',
    executionType: 'Approval Required',
    artexControlId: 'ARTEX-DC-04',
    artexCategory: 'Cryptographic Custody',
    mitreTechnique: 'T1552.004',
    estimatedSeconds: 3.1,
    parameterLabel: 'HSM Partition / Failover Slot',
    defaultParameter: 'EU-PQC-HA01-STANDBY02',
    commandTemplate: 'nethsm-cli cluster-sync --recover --group {{target}} && nft add rule inet hsm_guard ntls_in ip saddr != 10.9.0.0/24 drop',
    expectedOutcome: 'Root ML-KEM-1024 wrapping keys preserved on healthy HA member while locking tampered PED slot.',
    rollbackTemplate: 'nethsm-cli cluster-sync --verify --group {{target}}',
  },
  {
    templateId: 'artex-dc-05',
    kind: 'artex_control',
    title: 'ARTEX-DC-05 · ZTNA East-West Micro-Segmentation & SVID Revoke',
    subtitle: 'Internal Segmentation · Short-lived SPIFFE SVID & ML-KEM-768 rekey',
    phase: 'Eradication',
    targetPlatform: 'ZTNA Policy Controller',
    executionType: 'Automated',
    artexControlId: 'ARTEX-DC-05',
    artexCategory: 'Internal Segmentation',
    mitreTechnique: 'T1021.004',
    estimatedSeconds: 2.4,
    parameterLabel: 'ZTNA Peer / Enclave ID',
    defaultParameter: 'enclave-eu-core-payments',
    commandTemplate: 'ztna-ctl svid revoke --enclave {{target}} --enforce-pqc ml-kem-768 --ttl 15m',
    expectedOutcome: 'Stale sessions invalidated and lateral movement confined to re-attested ML-KEM-768 peers.',
    rollbackTemplate: 'ztna-ctl policy restore --enclave {{target}}',
  },
  {
    templateId: 'artex-dc-06',
    kind: 'artex_control',
    title: 'ARTEX-DC-06 · Regional RPKI Invalid Prefix Upstream Reject',
    subtitle: 'Boundary Defense · eBGP RPKI-STRICT route-map deny 10',
    phase: 'Containment',
    targetPlatform: 'Border BGP / FRR / OpenBSD bgpd',
    executionType: 'Automated',
    artexControlId: 'ARTEX-DC-06',
    artexCategory: 'Boundary Defense',
    mitreTechnique: 'T1584.008',
    estimatedSeconds: 2.2,
    parameterLabel: 'Hijacked Prefix & Rogue ASN',
    defaultParameter: '185.220.104.0/24-AS49544',
    commandTemplate: 'vtysh -c "conf t" -c "route-map RPKI-STRICT deny 10" -c "match rpki invalid" # {{target}}',
    expectedOutcome: 'Invalid BGP prefix announcement dropped upstream across APAC, EMEA, and AMER IXP peers.',
    rollbackTemplate: 'vtysh -c "conf t" -c "no route-map RPKI-STRICT deny 10" # {{target}}',
  },

  // Low-Level Security Primitives
  {
    templateId: 'prim-xdp-drop',
    kind: 'primitive',
    title: 'Linux eBPF / XDP Line-Rate Blacklist',
    subtitle: '42 Mpps NIC-driver packet drop (84 ns latency)',
    phase: 'Containment',
    targetPlatform: 'Linux eBPF / XDP',
    executionType: 'Automated',
    mitreTechnique: 'T1498',
    estimatedSeconds: 0.9,
    parameterLabel: 'Source CIDR',
    defaultParameter: '198.51.100.0/24',
    commandTemplate: 'bpftool map update name xdp_blocklist key ip {{target}} value 1',
    expectedOutcome: 'Packets discarded inside NIC RX ring before sk_buff allocation.',
    rollbackTemplate: 'bpftool map delete name xdp_blocklist key ip {{target}}',
  },
  {
    templateId: 'prim-ipfw-dummynet',
    kind: 'primitive',
    title: 'FreeBSD IPFW Dummynet Rate Shaper',
    subtitle: 'Throttle suspicious egress flows to 64 Kbps quarantine pipe',
    phase: 'Containment',
    targetPlatform: 'FreeBSD IPFW',
    executionType: 'Automated',
    mitreTechnique: 'T1048',
    estimatedSeconds: 1.5,
    parameterLabel: 'Egress Host IP',
    defaultParameter: '10.42.8.19',
    commandTemplate: 'ipfw table 50 add {{target}} && ipfw pipe 1 config bw 64Kbit/s',
    expectedOutcome: 'Suspected data exfiltration throttled without disrupting forensic socket capture.',
    rollbackTemplate: 'ipfw table 50 delete {{target}}',
  },
  {
    templateId: 'prim-ram-forensics',
    kind: 'primitive',
    title: 'Volatile RAM & Syscall Ring-Buffer Capture',
    subtitle: 'SLH-DSA-256f hashed forensic bundle archived to WORM store',
    phase: 'Triage & Detection',
    targetPlatform: 'Forensic Collector / WORM',
    executionType: 'Automated',
    mitreTechnique: 'T1005',
    estimatedSeconds: 2.8,
    parameterLabel: 'Target Hostname',
    defaultParameter: 'edr-linux-prod-01',
    commandTemplate: 'aegis-forensics snapshot --host {{target}} --ram --ebpf-ring --sign slh-dsa-256f',
    expectedOutcome: 'Court-admissible volatile memory and syscall timeline preserved with cryptographic seal.',
    rollbackTemplate: 'aegis-forensics tag-archive --host {{target}} --status reviewed',
  },
  {
    templateId: 'prim-edr-yara-sweep',
    kind: 'primitive',
    title: 'Fleet-Wide YARA & File Integrity Verification',
    subtitle: 'Validate binary hashes and purge residual persistence artifacts',
    phase: 'Recovery',
    targetPlatform: 'AegisCore EDR Fleet',
    executionType: 'Automated',
    mitreTechnique: 'T1547',
    estimatedSeconds: 3.4,
    parameterLabel: 'YARA Ruleset / Scope',
    defaultParameter: 'artex_memory_implants.yar',
    commandTemplate: 'aegis-edr-ctl yara-sweep --ruleset {{target}} --verify-fim --fleet-all',
    expectedOutcome: 'All endpoints verified clean with zero residual persistence mechanisms before restoration.',
    rollbackTemplate: 'aegis-edr-ctl yara-sweep --abort {{target}}',
  },
];

interface StarterBlueprint {
  id: string;
  name: string;
  description: string;
  scenarioType: SoarPlaybook['scenarioType'];
  triggerCondition: string;
  autoScore: number;
  templateIds: string[];
}

const STARTER_BLUEPRINTS: StarterBlueprint[] = [
  {
    id: 'bp-c2-artex',
    name: 'C2 Beaconing & Lateral Containment',
    description: 'Forensic capture → ARTEX-DC-03 C2 sinkhole → ARTEX-DC-05 ZTNA revoke → YARA fleet sweep',
    scenarioType: 'c2_beaconing',
    triggerCondition: 'Anomaly Score >= 84 AND C2 beacon periodicity z-score > 3.2',
    autoScore: 84,
    templateIds: ['prim-ram-forensics', 'artex-dc-03', 'artex-dc-05', 'prim-edr-yara-sweep'],
  },
  {
    id: 'bp-rpki-perimeter',
    name: 'RPKI Hijack & Perimeter DDoS Shield',
    description: 'ARTEX-DC-06 RPKI reject → ARTEX-DC-01 PF ingress guard → eBPF/XDP line-rate drop',
    scenarioType: 'syn_flood_ddos',
    triggerCondition: 'BGP BMP RPKI Invalid prefix OR Ingress SYN rate > 25,000 pps',
    autoScore: 78,
    templateIds: ['artex-dc-06', 'artex-dc-01', 'prim-xdp-drop'],
  },
  {
    id: 'bp-hsm-ransomware',
    name: 'HSM Custody & Fileless Ransomware Freeze',
    description: 'ARTEX-DC-02 eBPF LSM freeze → ARTEX-DC-04 Open-Source HSM (NetHSM / SoftHSMv2) HA isolation → IPFW egress throttle',
    scenarioType: 'ransomware_lateral',
    triggerCondition: 'memfd_create unsigned payload OR Open-Source HSM (Nitrokey NetHSM / CrypTech) PED tamper event',
    autoScore: 90,
    templateIds: ['artex-dc-02', 'artex-dc-04', 'prim-ipfw-dummynet', 'prim-ram-forensics'],
  },
  {
    id: 'bp-agentic-nhi-pam',
    name: 'Agentic MCP Rug-Pull & PAM NHI Revocation',
    description: 'ARTEX-DC-05 ZTNA/NHI SVID revoke → ARTEX-DC-03 C2/API sinkhole → Forensic RAM capture',
    scenarioType: 'identity_pam_nhi',
    triggerCondition: 'MCP SHA-256 tool-manifest drift OR CyberArk/WALLIX privileged session anomaly >= 86',
    autoScore: 86,
    templateIds: ['artex-dc-05', 'artex-dc-03', 'prim-ram-forensics'],
  },
  {
    id: 'bp-nsx-illumio-ringfence',
    name: 'NSX-T DFW & Illumio VEN Microsegment Ring-Fence',
    description: 'ARTEX-DC-05 east-west default-deny → eBPF XDP line-rate drop → YARA fleet sweep',
    scenarioType: 'cloud_k8s_microseg',
    triggerCondition: 'NSX-T IDS/IPS critical lateral alert OR Illumio VEN policy violation burst > 25/min',
    autoScore: 84,
    templateIds: ['artex-dc-05', 'prim-xdp-drop', 'prim-edr-yara-sweep'],
  },
  {
    id: 'bp-cra-enisa-zeroday',
    name: 'EU CRA Art. 14 Zero-Day Shield & 24h Intake',
    description: 'ARTEX-DC-01 PF virtual patch → ARTEX-DC-03 RPZ sinkhole → Forensic capture & ENISA SRP staging',
    scenarioType: 'compliance_cra_nis2',
    triggerCondition: 'Actively exploited CISA KEV / CVE matched in CycloneDX 1.6 SBOM inventory',
    autoScore: 83,
    templateIds: ['artex-dc-01', 'artex-dc-03', 'prim-ram-forensics'],
  },
  {
    id: 'bp-ransomware-multios-isolation',
    name: 'Ransomware Multi-OS Firewall Isolation',
    description: 'ARTEX-DC-01 OpenBSD PF lock → FreeBSD IPFW drop → Linux eBPF XDP drop → ARTEX-DC-02 EDR freeze & RAM capture',
    scenarioType: 'ransomware_lateral',
    triggerCondition: 'Canary file entropy > 7.90 bits/byte OR VSS shadow deletion + lateral SMB/WinRM spread',
    autoScore: 84,
    templateIds: ['artex-dc-01', 'prim-ipfw-dummynet', 'prim-xdp-drop', 'artex-dc-02', 'prim-ram-forensics'],
  },
];

function createNodeFromTemplate(tpl: WorkflowPaletteBlock): ChainedWorkflowNode {
  return {
    instanceId: `node-${tpl.templateId}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    templateId: tpl.templateId,
    kind: tpl.kind,
    title: tpl.title,
    phase: tpl.phase,
    targetPlatform: tpl.targetPlatform,
    executionType: tpl.executionType,
    artexControlId: tpl.artexControlId,
    artexCategory: tpl.artexCategory,
    mitreTechnique: tpl.mitreTechnique,
    estimatedSeconds: tpl.estimatedSeconds,
    parameterLabel: tpl.parameterLabel,
    parameterValue: tpl.defaultParameter,
    commandTemplate: tpl.commandTemplate,
    expectedOutcome: tpl.expectedOutcome,
    rollbackTemplate: tpl.rollbackTemplate,
  };
}

interface PlaybookWorkflowArchitectProps {
  onDeployPlaybook: (playbook: SoarPlaybook) => void;
}

export const PlaybookWorkflowArchitect: React.FC<PlaybookWorkflowArchitectProps> = ({
  onDeployPlaybook,
}) => {
  const [paletteFilter, setPaletteFilter] = useState<'ALL' | 'artex_control' | 'primitive'>('ALL');
  const [pipelineTitle, setPipelineTitle] = useState<string>(
    'ARTEX Multi-Layer C2 & Lateral Containment Pipeline'
  );
  const [scenarioType, setScenarioType] = useState<SoarPlaybook['scenarioType']>('c2_beaconing');
  const [triggerCondition, setTriggerCondition] = useState<string>(
    'Anomaly Score >= 84 AND ARTEX-DC-03/DC-05 behavioral drift detected'
  );
  const [autoExecuteScore, setAutoExecuteScore] = useState<number>(84);

  const [chain, setChain] = useState<ChainedWorkflowNode[]>(() => {
    return ['prim-ram-forensics', 'artex-dc-03', 'artex-dc-05']
      .map((id) => WORKFLOW_PALETTE.find((b) => b.templateId === id))
      .filter((b): b is WorkflowPaletteBlock => Boolean(b))
      .map(createNodeFromTemplate);
  });

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(() => chain[0]?.instanceId ?? null);
  const [dragPayload, setDragPayload] = useState<{
    source: 'palette' | 'canvas';
    id: string;
  } | null>(null);
  const [dropTargetIndex, setDropTargetIndex] = useState<number | null>(null);
  const [isDryRunning, setIsDryRunning] = useState(false);
  const [validatedNodeIds, setValidatedNodeIds] = useState<string[]>([]);
  const [showCompiledSpec, setShowCompiledSpec] = useState(false);
  const [deployFeedback, setDeployFeedback] = useState<string | null>(null);

  const filteredPalette = useMemo(() => {
    if (paletteFilter === 'ALL') return WORKFLOW_PALETTE;
    return WORKFLOW_PALETTE.filter((item) => item.kind === paletteFilter);
  }, [paletteFilter]);

  const selectedNode = useMemo(
    () => chain.find((n) => n.instanceId === selectedNodeId) || chain[0] || null,
    [chain, selectedNodeId]
  );

  const pipelineMetrics = useMemo(() => {
    const totalSeconds = Number(
      chain.reduce((acc, n) => acc + n.estimatedSeconds, 0).toFixed(1)
    );
    const artexControls = Array.from(
      new Set(chain.map((n) => n.artexControlId).filter((x): x is ArtexControlId => Boolean(x)))
    );
    const mitreList = Array.from(new Set(chain.map((n) => n.mitreTechnique)));
    const automatedSteps = chain.filter((n) => n.executionType === 'Automated').length;
    return { totalSeconds, artexControls, mitreList, automatedSteps };
  }, [chain]);

  const compiledPlaybook: SoarPlaybook = useMemo(() => {
    const steps: SoarPlaybookStep[] = chain.map((node, idx) => ({
      stepNumber: idx + 1,
      phase: node.phase,
      name: node.title,
      targetPlatform: node.targetPlatform,
      executionType: node.executionType,
      command: node.commandTemplate.replace(/\{\{target\}\}/g, node.parameterValue || 'all'),
      expectedOutcome: node.expectedOutcome,
      rollbackAction: node.rollbackTemplate.replace(/\{\{target\}\}/g, node.parameterValue || 'all'),
      status: 'pending',
    }));

    return {
      playbookId: `PB-ARCH-${Date.now().toString(36).slice(-4).toUpperCase()}`,
      title: pipelineTitle.trim() || 'Untitled ARTEX Automation Pipeline',
      scenarioType,
      objective: `Visually architected ${chain.length}-stage defensive pipeline covering ${
        pipelineMetrics.artexControls.length > 0
          ? pipelineMetrics.artexControls.join(', ')
          : 'multi-OS security primitives'
      }.`,
      triggerCondition: triggerCondition.trim() || 'Manual or Autonomous SOC Trigger',
      autoExecuteOnScore: autoExecuteScore,
      steps,
      estimatedContainmentSeconds: Math.max(1, Math.round(pipelineMetrics.totalSeconds)),
      mitreCoverage:
        pipelineMetrics.mitreList.length > 0 ? pipelineMetrics.mitreList : ['T1071.001'],
      executionStatus: 'idle',
    };
  }, [chain, pipelineTitle, scenarioType, triggerCondition, autoExecuteScore, pipelineMetrics]);

  const addTemplateAtIndex = (templateId: string, insertIndex?: number) => {
    const tpl = WORKFLOW_PALETTE.find((b) => b.templateId === templateId);
    if (!tpl) return;
    const newNode = createNodeFromTemplate(tpl);
    setChain((prev) => {
      const next = [...prev];
      const idx = insertIndex === undefined ? next.length : Math.max(0, Math.min(next.length, insertIndex));
      next.splice(idx, 0, newNode);
      return next;
    });
    setSelectedNodeId(newNode.instanceId);
    setValidatedNodeIds([]);
  };

  const moveCanvasNode = (fromInstanceId: string, toIndex: number) => {
    setChain((prev) => {
      const fromIdx = prev.findIndex((n) => n.instanceId === fromInstanceId);
      if (fromIdx === -1) return prev;
      const next = [...prev];
      const [moved] = next.splice(fromIdx, 1);
      const adjustedTarget = fromIdx < toIndex ? toIndex - 1 : toIndex;
      const clamped = Math.max(0, Math.min(next.length, adjustedTarget));
      next.splice(clamped, 0, moved);
      return next;
    });
    setValidatedNodeIds([]);
  };

  const handleCanvasDrop = (e: React.DragEvent, targetIdx?: number) => {
    e.preventDefault();
    e.stopPropagation();
    const rawSource = e.dataTransfer.getData('application/x-aegis-source') || dragPayload?.source;
    const rawId = e.dataTransfer.getData('application/x-aegis-id') || dragPayload?.id;

    if (rawSource === 'palette' && rawId) {
      addTemplateAtIndex(rawId, targetIdx);
    } else if (rawSource === 'canvas' && rawId) {
      moveCanvasNode(rawId, targetIdx ?? chain.length);
    }

    setDragPayload(null);
    setDropTargetIndex(null);
  };

  const handleStepShift = (idx: number, direction: -1 | 1) => {
    const nextIdx = idx + direction;
    if (nextIdx < 0 || nextIdx >= chain.length) return;
    setChain((prev) => {
      const copy = [...prev];
      const [item] = copy.splice(idx, 1);
      copy.splice(nextIdx, 0, item);
      return copy;
    });
    setValidatedNodeIds([]);
  };

  const handleRemoveNode = (instanceId: string) => {
    setChain((prev) => {
      const filtered = prev.filter((n) => n.instanceId !== instanceId);
      if (selectedNodeId === instanceId) {
        setSelectedNodeId(filtered[0]?.instanceId ?? null);
      }
      return filtered;
    });
    setValidatedNodeIds((prev) => prev.filter((id) => id !== instanceId));
  };

  const handleUpdateSelectedNode = (patch: Partial<ChainedWorkflowNode>) => {
    if (!selectedNode) return;
    setChain((prev) =>
      prev.map((n) => (n.instanceId === selectedNode.instanceId ? { ...n, ...patch } : n))
    );
    setValidatedNodeIds([]);
  };

  const handleLoadStarter = (bp: StarterBlueprint) => {
    const built = bp.templateIds
      .map((id) => WORKFLOW_PALETTE.find((b) => b.templateId === id))
      .filter((b): b is WorkflowPaletteBlock => Boolean(b))
      .map(createNodeFromTemplate);
    setPipelineTitle(bp.name);
    setScenarioType(bp.scenarioType);
    setTriggerCondition(bp.triggerCondition);
    setAutoExecuteScore(bp.autoScore);
    setChain(built);
    setSelectedNodeId(built[0]?.instanceId ?? null);
    setValidatedNodeIds([]);
    setDeployFeedback(`Loaded starter blueprint "${bp.name}". Drag or edit any node before deploying.`);
    window.setTimeout(() => setDeployFeedback(null), 4500);
  };

  const handleDryRunPipeline = () => {
    if (chain.length === 0 || isDryRunning) return;
    setIsDryRunning(true);
    setValidatedNodeIds([]);
    chain.forEach((node, idx) => {
      window.setTimeout(() => {
        setValidatedNodeIds((prev) => [...prev, node.instanceId]);
        if (idx === chain.length - 1) {
          setIsDryRunning(false);
        }
      }, (idx + 1) * 280);
    });
  };

  const handleDeployPipeline = () => {
    if (chain.length === 0) return;
    onDeployPlaybook(compiledPlaybook);
    setDeployFeedback(
      `Deployed "${compiledPlaybook.title}" (${compiledPlaybook.playbookId}) with ${compiledPlaybook.steps.length} chained steps into SOAR Orchestrator.`
    );
    window.setTimeout(() => setDeployFeedback(null), 6000);
  };

  return (
    <section
      aria-label="Playbook Workflow Architect"
      className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Architect Header */}
      <div className="px-5 py-4 bg-slate-950 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Workflow className="w-4 h-4 text-cyan-400 shrink-0" />
            <h2 className="text-base font-bold text-slate-100">
              Playbook Workflow Architect (Visual Drag-and-Drop Builder)
            </h2>
            <span className="text-xs font-mono text-emerald-400">
              Zero Raw JSON Required
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Drag security primitives and ARTEX framework controls onto the pipeline canvas to visually chain, reorder, validate, and deploy live SOAR automation playbooks.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs shrink-0">
          <button
            type="button"
            onClick={handleDryRunPipeline}
            disabled={chain.length === 0 || isDryRunning}
            className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 font-semibold flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{isDryRunning ? 'Validating Chain...' : 'Dry-Run Validate'}</span>
          </button>
          <button
            type="button"
            onClick={handleDeployPipeline}
            disabled={chain.length === 0}
            className="px-3.5 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-bold flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
          >
            <Rocket className="w-3.5 h-3.5" />
            <span>Deploy Pipeline to SOAR</span>
          </button>
        </div>
      </div>

      {/* Starter Templates + Pipeline Telemetry Strip */}
      <div className="px-5 py-2.5 bg-slate-900/95 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-slate-400">Starter Templates:</span>
          {STARTER_BLUEPRINTS.map((bp) => (
            <button
              key={bp.id}
              type="button"
              onClick={() => handleLoadStarter(bp)}
              className="px-2.5 py-1 rounded bg-slate-950 hover:bg-slate-800 border border-slate-800 hover:border-cyan-500/40 text-slate-300 hover:text-cyan-200 text-[11px] transition-colors cursor-pointer whitespace-nowrap"
            >
              {bp.name}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400 tabular-nums">
          <span>
            Nodes: <strong className="text-slate-100">{chain.length}</strong>
          </span>
          <span aria-hidden="true">·</span>
          <span>
            Est. Containment: <strong className="text-cyan-300">{pipelineMetrics.totalSeconds}s</strong>
          </span>
          <span aria-hidden="true">·</span>
          <span>
            ARTEX Controls:{' '}
            <strong className="text-emerald-400">
              {pipelineMetrics.artexControls.length > 0
                ? pipelineMetrics.artexControls.join(', ')
                : 'None'}
            </strong>
          </span>
        </div>
      </div>

      {deployFeedback && (
        <div className="mx-5 mt-4 px-4 py-2.5 rounded-lg bg-emerald-950/35 border border-emerald-800 text-xs font-mono text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{deployFeedback}</span>
        </div>
      )}

      {/* 3-Column Architect Workspace: Palette | Drag-and-Drop Canvas | Node & Pipeline Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 divide-y xl:divide-y-0 xl:divide-x divide-slate-800">
        {/* LEFT (4 cols): Draggable Security Primitives & ARTEX Controls Palette */}
        <div className="xl:col-span-4 p-4 space-y-3 bg-slate-950/50">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-mono font-bold text-slate-200 flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5 text-cyan-400" />
              <span>Building Blocks Palette</span>
            </span>
            <div className="flex items-center gap-1 font-mono text-[10px]">
              {(
                [
                  { id: 'ALL', label: 'All' },
                  { id: 'artex_control', label: 'ARTEX' },
                  { id: 'primitive', label: 'Primitives' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setPaletteFilter(tab.id)}
                  className={`px-2 py-0.5 rounded border transition-colors cursor-pointer ${
                    paletteFilter === tab.id
                      ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <p className="text-[11px] text-slate-400">
            Drag any control block into the pipeline canvas, or click <span className="font-mono text-cyan-300">+ Chain</span> to append.
          </p>

          <div className="space-y-2 max-h-[540px] overflow-y-auto pr-1">
            {filteredPalette.map((block) => (
              <div
                key={block.templateId}
                draggable
                onDragStart={(e) => {
                  e.dataTransfer.setData('application/x-aegis-source', 'palette');
                  e.dataTransfer.setData('application/x-aegis-id', block.templateId);
                  e.dataTransfer.effectAllowed = 'copy';
                  setDragPayload({ source: 'palette', id: block.templateId });
                }}
                onDragEnd={() => {
                  setDragPayload(null);
                  setDropTargetIndex(null);
                }}
                className="p-3 rounded-lg bg-slate-900 hover:bg-slate-850 border border-slate-800 hover:border-cyan-500/50 transition-colors cursor-grab active:cursor-grabbing space-y-1.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-start gap-2 min-w-0">
                    <GripVertical className="w-3.5 h-3.5 text-slate-500 shrink-0 mt-0.5" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-100 leading-snug">
                        {block.title}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{block.subtitle}</div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => addTemplateAtIndex(block.templateId)}
                    className="px-2 py-1 rounded bg-slate-950 hover:bg-cyan-500/20 border border-slate-700 hover:border-cyan-500/50 text-[10px] font-mono font-semibold text-cyan-300 flex items-center gap-0.5 shrink-0 cursor-pointer whitespace-nowrap"
                  >
                    <Plus className="w-3 h-3" />
                    <span>Chain</span>
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] font-mono text-slate-500 pl-5 tabular-nums">
                  <span className={block.kind === 'artex_control' ? 'text-emerald-400' : 'text-cyan-400'}>
                    {block.kind === 'artex_control' ? block.artexControlId : 'Security Primitive'}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{block.phase}</span>
                  <span aria-hidden="true">·</span>
                  <span>{block.mitreTechnique}</span>
                  <span aria-hidden="true">·</span>
                  <span>~{block.estimatedSeconds}s</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* CENTER (4 cols): Visual Pipeline Canvas (Drop Zone + Chained Steps) */}
        <div
          className="xl:col-span-4 p-4 space-y-3 bg-slate-950/25 flex flex-col"
          onDragOver={(e) => {
            e.preventDefault();
            e.dataTransfer.dropEffect = dragPayload?.source === 'canvas' ? 'move' : 'copy';
          }}
          onDrop={(e) => handleCanvasDrop(e, chain.length)}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-mono font-bold text-slate-200 flex items-center gap-1.5">
              <Zap className="w-3.5 h-3.5 text-amber-400" />
              <span>Automation Pipeline Canvas</span>
            </span>
            {chain.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setChain([]);
                  setSelectedNodeId(null);
                  setValidatedNodeIds([]);
                }}
                className="text-[11px] font-mono text-slate-400 hover:text-red-300 flex items-center gap-1 cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Clear Canvas</span>
              </button>
            )}
          </div>

          {/* Trigger Anchor Node */}
          <div className="p-3 rounded-lg bg-slate-950 border border-cyan-500/40 font-mono text-xs space-y-1">
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-cyan-400 font-bold flex items-center gap-1.5">
                <Radio className="w-3.5 h-3.5" />
                <span>Entry Trigger</span>
              </span>
              <span className="text-slate-400 tabular-nums">Auto &ge; {autoExecuteScore}</span>
            </div>
            <div className="text-[11px] text-slate-300 leading-relaxed">{triggerCondition}</div>
          </div>

          {/* Chained Pipeline Nodes */}
          {chain.length === 0 ? (
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDropTargetIndex(0);
              }}
              onDrop={(e) => handleCanvasDrop(e, 0)}
              className={`flex-1 min-h-[260px] rounded-xl border-2 border-dashed flex flex-col items-center justify-center p-6 text-center space-y-2 transition-colors ${
                dropTargetIndex === 0
                  ? 'border-cyan-400 bg-cyan-950/20'
                  : 'border-slate-800 bg-slate-950/40'
              }`}
            >
              <Workflow className="w-7 h-7 text-slate-500" />
              <div className="text-xs font-semibold text-slate-300">
                Drop Security Primitives or ARTEX Controls Here
              </div>
              <p className="text-[11px] text-slate-500 max-w-xs">
                Drag blocks from the left palette or load a starter template above to assemble an automated containment sequence.
              </p>
            </div>
          ) : (
            <div className="space-y-1.5 flex-1">
              {chain.map((node, idx) => {
                const isSelected = selectedNode?.instanceId === node.instanceId;
                const isValidated = validatedNodeIds.includes(node.instanceId);
                const isDropOver = dropTargetIndex === idx;

                return (
                  <React.Fragment key={node.instanceId}>
                    {/* Directional Connector + Drop Insertion Slot */}
                    <div
                      onDragOver={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        setDropTargetIndex(idx);
                      }}
                      onDragLeave={() => setDropTargetIndex(null)}
                      onDrop={(e) => handleCanvasDrop(e, idx)}
                      className={`flex items-center justify-center transition-all ${
                        isDropOver
                          ? 'h-8 rounded-lg border-2 border-dashed border-cyan-400 bg-cyan-950/30 text-[10px] font-mono text-cyan-300'
                          : 'h-5 text-slate-600'
                      }`}
                    >
                      {isDropOver ? (
                        <span>Drop here as Step {idx + 1}</span>
                      ) : (
                        <ArrowDown className="w-3.5 h-3.5" />
                      )}
                    </div>

                    {/* Chained Node Card */}
                    <div
                      draggable
                      onDragStart={(e) => {
                        e.dataTransfer.setData('application/x-aegis-source', 'canvas');
                        e.dataTransfer.setData('application/x-aegis-id', node.instanceId);
                        e.dataTransfer.effectAllowed = 'move';
                        setDragPayload({ source: 'canvas', id: node.instanceId });
                      }}
                      onDragEnd={() => {
                        setDragPayload(null);
                        setDropTargetIndex(null);
                      }}
                      onClick={() => setSelectedNodeId(node.instanceId)}
                      className={`p-3 rounded-xl border transition-all cursor-pointer space-y-1.5 ${
                        isSelected
                          ? 'bg-slate-900 border-cyan-400 ring-1 ring-cyan-500/30'
                          : isValidated
                          ? 'bg-slate-950 border-emerald-700/80'
                          : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-start gap-2 min-w-0">
                          <span className="w-5 h-5 rounded bg-slate-900 border border-slate-700 text-[10px] font-mono font-bold text-cyan-300 flex items-center justify-center shrink-0 tabular-nums">
                            {idx + 1}
                          </span>
                          <div className="min-w-0">
                            <div className="text-xs font-bold text-slate-100 leading-snug">
                              {node.title}
                            </div>
                            <div className="text-[11px] font-mono text-slate-400 mt-0.5 truncate">
                              {node.targetPlatform} · {node.parameterValue}
                            </div>
                          </div>
                        </div>

                        <div className="flex items-center gap-0.5 shrink-0">
                          {isValidated && (
                            <CheckCircle2
                              className="w-3.5 h-3.5 text-emerald-400 mr-1"
                              aria-label="Dry-run validated"
                            />
                          )}
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleStepShift(idx, -1);
                            }}
                            disabled={idx === 0}
                            aria-label="Move step up"
                            className="p-1 text-slate-400 hover:text-slate-100 disabled:opacity-30 cursor-pointer"
                          >
                            <ArrowUp className="w-3 h-3" />
                          </button>
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleStepShift(idx, 1);
                            }}
                            disabled={idx === chain.length - 1}
                            aria-label="Move step down"
                            className="p-1 text-slate-400 hover:text-slate-100 disabled:opacity-30 cursor-pointer"
                          >
                            <ArrowDown className="w-3 h-3" />
                          </button>
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleRemoveNode(node.instanceId);
                            }}
                            aria-label="Remove step"
                            className="p-1 text-slate-400 hover:text-red-400 cursor-pointer"
                          >
                            <Trash2 className="w-3 h-3" />
                          </button>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-slate-500 pl-7 tabular-nums">
                        <span>
                          {node.phase} · {node.executionType}
                        </span>
                        <span className={node.artexControlId ? 'text-emerald-400' : 'text-cyan-400'}>
                          {node.artexControlId || node.mitreTechnique} · {node.estimatedSeconds}s
                        </span>
                      </div>
                    </div>
                  </React.Fragment>
                );
              })}

              {/* Bottom Append Drop Zone */}
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  setDropTargetIndex(chain.length);
                }}
                onDragLeave={() => setDropTargetIndex(null)}
                onDrop={(e) => handleCanvasDrop(e, chain.length)}
                className={`mt-2 p-2.5 rounded-lg border border-dashed text-center text-[11px] font-mono transition-colors ${
                  dropTargetIndex === chain.length
                    ? 'border-cyan-400 bg-cyan-950/30 text-cyan-300'
                    : 'border-slate-800 text-slate-500'
                }`}
              >
                Drop block here to append as Step {chain.length + 1}
              </div>
            </div>
          )}
        </div>

        {/* RIGHT (4 cols): Pipeline Settings & Visual Step Parameter Inspector */}
        <div className="xl:col-span-4 p-4 space-y-4 bg-slate-900">
          {/* Pipeline Metadata Config */}
          <div className="space-y-3 pb-4 border-b border-slate-800">
            <div className="text-xs font-mono font-bold text-slate-200 flex items-center gap-1.5">
              <SlidersHorizontal className="w-3.5 h-3.5 text-cyan-400" />
              <span>Pipeline Configuration</span>
            </div>

            <div className="space-y-2 text-xs">
              <div>
                <label className="text-[11px] font-mono text-slate-400 block mb-1">
                  Pipeline Name
                </label>
                <input
                  type="text"
                  value={pipelineTitle}
                  onChange={(e) => setPipelineTitle(e.target.value)}
                  className="w-full px-3 py-1.5 rounded-md bg-slate-950 border border-slate-800 text-slate-100 text-xs focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="text-[11px] font-mono text-slate-400 block mb-1">
                    Scenario Category
                  </label>
                  <select
                    value={scenarioType}
                    onChange={(e) =>
                      setScenarioType(e.target.value as SoarPlaybook['scenarioType'])
                    }
                    className="w-full px-2.5 py-1.5 rounded-md bg-slate-950 border border-slate-800 text-slate-200 text-xs font-mono cursor-pointer"
                  >
                    <option value="c2_beaconing">C2 &amp; Exfiltration</option>
                    <option value="syn_flood_ddos">Boundary / DDoS</option>
                    <option value="ransomware_lateral">Ransomware / Lateral</option>
                    <option value="identity_pam_nhi">PAM &amp; Agentic NHI</option>
                    <option value="cloud_k8s_microseg">NSX-T / Illumio / K8s</option>
                    <option value="hsm_pqc_crypto">HSM / PQC / Firmware</option>
                    <option value="dns_exfil_bgp">BGP / RPKI / DNS</option>
                    <option value="compliance_cra_nis2">EU CRA Art. 14 / NIS2</option>
                  </select>
                </div>

                <div>
                  <label className="text-[11px] font-mono text-slate-400 block mb-1">
                    Auto-Trigger Score
                  </label>
                  <input
                    type="number"
                    min={50}
                    max={99}
                    value={autoExecuteScore}
                    onChange={(e) => setAutoExecuteScore(Number(e.target.value))}
                    className="w-full px-2.5 py-1.5 rounded-md bg-slate-950 border border-slate-800 text-slate-200 text-xs font-mono tabular-nums"
                  />
                </div>
              </div>

              <div>
                <label className="text-[11px] font-mono text-slate-400 block mb-1">
                  Trigger Condition
                </label>
                <input
                  type="text"
                  value={triggerCondition}
                  onChange={(e) => setTriggerCondition(e.target.value)}
                  className="w-full px-3 py-1.5 rounded-md bg-slate-950 border border-slate-800 text-slate-200 text-xs font-mono focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>
          </div>

          {/* Selected Node Visual Parameter Editor */}
          {selectedNode ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-mono font-bold text-slate-200 flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Selected Step Inspector</span>
                </span>
                {selectedNode.artexControlId && (
                  <span className="text-[11px] font-mono font-bold text-emerald-400">
                    {selectedNode.artexControlId}
                  </span>
                )}
              </div>

              <div className="space-y-2.5 text-xs">
                <div>
                  <label className="text-[11px] font-mono text-slate-400 block mb-1">
                    Step Title
                  </label>
                  <input
                    type="text"
                    value={selectedNode.title}
                    onChange={(e) => handleUpdateSelectedNode({ title: e.target.value })}
                    className="w-full px-3 py-1.5 rounded-md bg-slate-950 border border-slate-800 text-slate-100 text-xs"
                  />
                </div>

                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="text-[11px] font-mono text-slate-400 block mb-1">
                      SOAR Phase
                    </label>
                    <select
                      value={selectedNode.phase}
                      onChange={(e) =>
                        handleUpdateSelectedNode({
                          phase: e.target.value as SoarPlaybookStep['phase'],
                        })
                      }
                      className="w-full px-2 py-1.5 rounded-md bg-slate-950 border border-slate-800 text-slate-200 text-xs font-mono cursor-pointer"
                    >
                      <option value="Triage & Detection">Triage &amp; Detection</option>
                      <option value="Containment">Containment</option>
                      <option value="Eradication">Eradication</option>
                      <option value="Recovery">Recovery</option>
                      <option value="Post-Incident">Post-Incident</option>
                    </select>
                  </div>

                  <div>
                    <label className="text-[11px] font-mono text-slate-400 block mb-1">
                      Execution Mode
                    </label>
                    <select
                      value={selectedNode.executionType}
                      onChange={(e) =>
                        handleUpdateSelectedNode({
                          executionType: e.target.value as SoarPlaybookStep['executionType'],
                        })
                      }
                      className="w-full px-2 py-1.5 rounded-md bg-slate-950 border border-slate-800 text-slate-200 text-xs font-mono cursor-pointer"
                    >
                      <option value="Automated">Automated</option>
                      <option value="Approval Required">Approval Required</option>
                    </select>
                  </div>
                </div>

                <div>
                  <label className="text-[11px] font-mono text-slate-400 block mb-1">
                    {selectedNode.parameterLabel}
                  </label>
                  <input
                    type="text"
                    value={selectedNode.parameterValue}
                    onChange={(e) =>
                      handleUpdateSelectedNode({ parameterValue: e.target.value })
                    }
                    className="w-full px-3 py-1.5 rounded-md bg-slate-950 border border-slate-800 text-cyan-300 text-xs font-mono"
                  />
                </div>

                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                  <div className="text-[10px] font-mono text-slate-500 flex items-center gap-1">
                    <Terminal className="w-3 h-3 text-amber-400" />
                    <span>Auto-Synthesized Enforcement Command</span>
                  </div>
                  <code className="block text-[11px] font-mono text-amber-300 break-all">
                    ${' '}
                    {selectedNode.commandTemplate.replace(
                      /\{\{target\}\}/g,
                      selectedNode.parameterValue || 'all'
                    )}
                  </code>
                </div>
              </div>
            </div>
          ) : (
            <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-500">
              Select a chained node on the canvas to configure its parameters.
            </div>
          )}

          {/* Optional Read-Only Spec Preview Toggle */}
          <div className="pt-2 border-t border-slate-800">
            <button
              type="button"
              onClick={() => setShowCompiledSpec((v) => !v)}
              className="text-[11px] font-mono text-slate-400 hover:text-cyan-300 flex items-center gap-1.5 cursor-pointer"
            >
              <Code2 className="w-3.5 h-3.5" />
              <span>
                {showCompiledSpec
                  ? 'Hide Auto-Compiled Pipeline Manifest'
                  : 'Inspect Auto-Compiled Manifest (Read-Only)'}
              </span>
            </button>
            {showCompiledSpec && (
              <pre className="mt-2 p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-[10px] font-mono text-slate-400 max-h-44 overflow-auto">
                {JSON.stringify(compiledPlaybook, null, 2)}
              </pre>
            )}
          </div>
        </div>
      </div>
    </section>
  );
};
