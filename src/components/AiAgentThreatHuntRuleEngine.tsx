import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Bot,
  Play,
  Pause,
  Plus,
  Trash2,
  Copy,
  Check,
  Download,
  Search,
  ShieldCheck,
  Terminal,
  Zap,
  Sliders,
  Crosshair,
  RefreshCw,
  ChevronDown,
  ChevronUp,
  Layers,
  FileCode2,
} from 'lucide-react';
import {
  AiAgentStatus,
  EdrSensor,
  EventSeverity,
  FirewallNode,
  TelemetryEvent,
} from '../types/security';
import { normalizeToZuluStamp } from '../utils/zuluTime';

export type HuntTargetPlatform = TelemetryEvent['platform'];

export type HuntConditionField =
  | 'severity'
  | 'proto'
  | 'action'
  | 'dstPort'
  | 'anomalyDelta'
  | 'messageContains'
  | 'mitreTactic';

export type HuntConditionOperator = 'eq' | 'gte' | 'contains' | 'in';

export interface HuntRuleCondition {
  id: string;
  field: HuntConditionField;
  operator: HuntConditionOperator;
  value: string;
}

export type HuntAutomatedAction =
  | 'ALERT_SOC'
  | 'QUARANTINE_IP'
  | 'SYNTHESIZE_MULTI_OS_BLOCK'
  | 'ISOLATE_EDR_SENSOR'
  | 'TRIGGER_SOAR_PLAYBOOK';

export interface AiThreatHuntRule {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  autoEnforce: boolean;
  severity: 'critical' | 'high' | 'medium';
  assignedAgentRole: AiAgentStatus['role'];
  targetPlatforms: HuntTargetPlatform[];
  combinator: 'ALL' | 'ANY';
  conditions: HuntRuleCondition[];
  action: HuntAutomatedAction;
  mitreTechnique: string;
  mitreTactic: string;
  complianceRef: string;
  confidenceThresholdPct: number;
  cooldownSeconds: number;
  lastTriggeredUtc?: string;
  hitCount: number;
}

export interface HuntFindingRecord {
  findingId: string;
  ruleId: string;
  ruleName: string;
  severity: 'critical' | 'high' | 'medium';
  agentRole: AiAgentStatus['role'];
  detectedAtUtc: string;
  matchedEvents: TelemetryEvent[];
  affectedPlatforms: HuntTargetPlatform[];
  affectedDevices: string[];
  topSourceIp: string;
  maxSigma: number;
  recommendedAction: HuntAutomatedAction;
  enforced: boolean;
  mitreTechnique: string;
  mitreTactic: string;
  complianceRef: string;
}

export interface AiAgentThreatHuntRuleEngineProps {
  agents: AiAgentStatus[];
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  isAutonomousMode: boolean;
  seedEvent?: TelemetryEvent | null;
  onClearSeedEvent?: () => void;
  onQuarantineIp?: (ip: string) => void;
  onBlockPerimeterFirewall?: (entry: {
    indicator: string;
    severity: 'critical' | 'high' | 'medium';
    reason: string;
    sourceSystem: string;
  }) => void;
  onEmitHuntTelemetryEvent?: (event: TelemetryEvent) => void;
  onTriggerPlaybookExecution?: () => void;
}

const ALL_PLATFORMS: HuntTargetPlatform[] = [
  'OpenBSD',
  'FreeBSD',
  'Linux',
  'PaloAlto',
  'Fortinet',
  'Cisco',
  'EDR',
  'OpenHSM',
];

const SEVERITY_RANK: Record<EventSeverity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const ACTION_LABELS: Record<HuntAutomatedAction, string> = {
  ALERT_SOC: 'Escalate SOC Alert',
  QUARANTINE_IP: 'Quarantine Source IP',
  SYNTHESIZE_MULTI_OS_BLOCK: 'Multi-OS Firewall Block',
  ISOLATE_EDR_SENSOR: 'Isolate EDR Host',
  TRIGGER_SOAR_PLAYBOOK: 'Trigger SOAR Playbook',
};

const INITIAL_HUNT_RULES: AiThreatHuntRule[] = [
  {
    id: 'HR-MOS-001',
    name: 'Cross-OS C2 Beaconing & High-Sigma Lateral Spool',
    description:
      'Hunts synchronized TLS/TCP command-and-control beacons and lateral movement bursts exceeding 3.2σ across OpenBSD PF, Linux eBPF/nftables, and commercial NGFW edges.',
    enabled: true,
    autoEnforce: true,
    severity: 'critical',
    assignedAgentRole: 'Deep Threat Hunter',
    targetPlatforms: ['OpenBSD', 'Linux', 'PaloAlto', 'Fortinet', 'EDR'],
    combinator: 'ALL',
    conditions: [
      { id: 'c1', field: 'severity', operator: 'gte', value: 'high' },
      { id: 'c2', field: 'anomalyDelta', operator: 'gte', value: '3.2' },
    ],
    action: 'SYNTHESIZE_MULTI_OS_BLOCK',
    mitreTechnique: 'T1071.001 - Application Layer Protocol',
    mitreTactic: 'Command and Control',
    complianceRef: 'NIST CSF DE.CM-01 · NIS2 Art. 21',
    confidenceThresholdPct: 88,
    cooldownSeconds: 60,
    hitCount: 0,
  },
  {
    id: 'HR-MOS-002',
    name: 'Fileless Kernel Execution & Memory Injection (Linux/BSD EDR)',
    description:
      'Detects memfd_create, ptrace injection, or unsigned kernel module probes across Linux eBPF and BSD endpoint sensors before credential dumping occurs.',
    enabled: true,
    autoEnforce: false,
    severity: 'critical',
    assignedAgentRole: 'Deep Threat Hunter',
    targetPlatforms: ['Linux', 'EDR', 'OpenBSD', 'FreeBSD'],
    combinator: 'ANY',
    conditions: [
      { id: 'c3', field: 'messageContains', operator: 'contains', value: 'memfd' },
      { id: 'c4', field: 'messageContains', operator: 'contains', value: 'ptrace' },
      { id: 'c5', field: 'messageContains', operator: 'contains', value: 'beacon' },
    ],
    action: 'ISOLATE_EDR_SENSOR',
    mitreTechnique: 'T1055.008 - Ptrace System Calls',
    mitreTactic: 'Defense Evasion',
    complianceRef: 'DORA Art. 17 · ANSSI BP-028',
    confidenceThresholdPct: 91,
    cooldownSeconds: 90,
    hitCount: 0,
  },
  {
    id: 'HR-MOS-003',
    name: 'OpenBSD PF / FreeBSD IPFW SYN Flood & State Table Exhaustion',
    description:
      'Identifies high-rate TCP SYN bursts and state table exhaustion patterns targeting BSD perimeter firewalls and triggers adaptive rate-limiting + table drop.',
    enabled: true,
    autoEnforce: true,
    severity: 'high',
    assignedAgentRole: 'Predictive Behavioral Modeler',
    targetPlatforms: ['OpenBSD', 'FreeBSD', 'Linux'],
    combinator: 'ALL',
    conditions: [
      { id: 'c6', field: 'proto', operator: 'eq', value: 'TCP' },
      { id: 'c7', field: 'messageContains', operator: 'contains', value: 'SYN' },
    ],
    action: 'QUARANTINE_IP',
    mitreTechnique: 'T1498.001 - Direct Network Flood',
    mitreTactic: 'Impact',
    complianceRef: 'NIS2 ReCyF Obj. 14 · EBIOS-RM',
    confidenceThresholdPct: 84,
    cooldownSeconds: 45,
    hitCount: 0,
  },
  {
    id: 'HR-MOS-004',
    name: 'Covert DNS Tunneling & High-Entropy Subdomain Exfiltration',
    description:
      'Correlates anomalous UDP/53 TXT or high-entropy DNS egress patterns across multi-OS border gateways and internal resolvers.',
    enabled: true,
    autoEnforce: false,
    severity: 'high',
    assignedAgentRole: 'Log & Packet Collector',
    targetPlatforms: ['OpenBSD', 'FreeBSD', 'Linux', 'PaloAlto', 'Cisco'],
    combinator: 'ANY',
    conditions: [
      { id: 'c8', field: 'proto', operator: 'eq', value: 'DNS' },
      { id: 'c9', field: 'dstPort', operator: 'eq', value: '53' },
    ],
    action: 'SYNTHESIZE_MULTI_OS_BLOCK',
    mitreTechnique: 'T1048.003 - Exfiltration Over Unencrypted Non-C2 Protocol',
    mitreTactic: 'Exfiltration',
    complianceRef: 'NIST CSF DE.AE-02 · DORA Art. 9',
    confidenceThresholdPct: 86,
    cooldownSeconds: 120,
    hitCount: 0,
  },
  {
    id: 'HR-MOS-005',
    name: 'Multi-OS SSH Credential Spray & Bastion Brute-Force',
    description:
      'Hunts distributed SSH/22 authentication sprays across OpenBSD, FreeBSD, Linux bastions, and commercial firewall management planes.',
    enabled: true,
    autoEnforce: true,
    severity: 'high',
    assignedAgentRole: 'SOAR Autonomous Responder',
    targetPlatforms: ['OpenBSD', 'FreeBSD', 'Linux', 'Fortinet', 'Cisco'],
    combinator: 'ANY',
    conditions: [
      { id: 'c10', field: 'proto', operator: 'eq', value: 'SSH' },
      { id: 'c11', field: 'dstPort', operator: 'eq', value: '22' },
    ],
    action: 'QUARANTINE_IP',
    mitreTechnique: 'T1110.003 - Password Spraying',
    mitreTactic: 'Credential Access',
    complianceRef: 'CIS Controls v8 · ANSSI SecNumCloud 3.2',
    confidenceThresholdPct: 89,
    cooldownSeconds: 60,
    hitCount: 0,
  },
  {
    id: 'HR-MOS-006',
    name: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) PKCS#11 Tamper & PQC Key Zeroization Guard',
    description:
      'Monitors HSM partition authentication failures, NTLS certificate drift, and PED tamper pre-trips protecting FIPS 203–206 PQC root keys.',
    enabled: true,
    autoEnforce: true,
    severity: 'critical',
    assignedAgentRole: 'SOAR Autonomous Responder',
    targetPlatforms: ['OpenHSM', 'OpenBSD', 'Linux'],
    combinator: 'ANY',
    conditions: [
      { id: 'c12', field: 'messageContains', operator: 'contains', value: 'HSM' },
      { id: 'c13', field: 'messageContains', operator: 'contains', value: 'PKCS#11' },
      { id: 'c14', field: 'messageContains', operator: 'contains', value: 'tamper' },
    ],
    action: 'TRIGGER_SOAR_PLAYBOOK',
    mitreTechnique: 'T1489 - Service Stop (Root Key Custody)',
    mitreTactic: 'Impact',
    complianceRef: 'FIPS 140-3 L3 · DORA Art. 19',
    confidenceThresholdPct: 95,
    cooldownSeconds: 30,
    hitCount: 0,
  },
];

function evaluateCondition(evt: TelemetryEvent, cond: HuntRuleCondition): boolean {
  const raw = cond.value.trim();
  if (!raw) return true;

  switch (cond.field) {
    case 'severity': {
      const target = raw.toLowerCase() as EventSeverity;
      const evtRank = SEVERITY_RANK[evt.severity] ?? 0;
      const targetRank = SEVERITY_RANK[target] ?? 2;
      return cond.operator === 'gte' ? evtRank >= targetRank : evt.severity === target;
    }
    case 'proto':
      return evt.proto.toLowerCase() === raw.toLowerCase();
    case 'action':
      return evt.action.toLowerCase() === raw.toLowerCase();
    case 'dstPort': {
      const port = Number(raw);
      if (Number.isNaN(port)) return false;
      return cond.operator === 'gte' ? evt.dstPort >= port : evt.dstPort === port;
    }
    case 'anomalyDelta': {
      const threshold = Number(raw);
      if (Number.isNaN(threshold)) return false;
      return (evt.anomalyDelta ?? 0) >= threshold;
    }
    case 'messageContains': {
      const haystack = `${evt.message} ${evt.device} ${evt.process ?? ''} ${evt.mitreTechnique ?? ''}`.toLowerCase();
      return haystack.includes(raw.toLowerCase());
    }
    case 'mitreTactic':
      return (evt.mitreTactic ?? '').toLowerCase().includes(raw.toLowerCase());
    default:
      return false;
  }
}

function evaluateRuleAgainstEvents(
  rule: AiThreatHuntRule,
  events: TelemetryEvent[]
): TelemetryEvent[] {
  if (!rule.enabled) return [];
  return events.filter((evt) => {
    if (
      rule.targetPlatforms.length > 0 &&
      !rule.targetPlatforms.includes(evt.platform)
    ) {
      return false;
    }
    if (rule.conditions.length === 0) return true;
    if (rule.combinator === 'ALL') {
      return rule.conditions.every((c) => evaluateCondition(evt, c));
    }
    return rule.conditions.some((c) => evaluateCondition(evt, c));
  });
}

function synthesizeMultiOsCommands(ip: string, ruleId: string) {
  const safeIp = ip || '185.220.101.45';
  const tag = ruleId.toLowerCase().replace(/[^a-z0-9_-]/g, '');
  return {
    openbsd: `pfctl -t <aegis_hunt_drop> -T add ${safeIp} # ${ruleId}`,
    freebsd: `ipfw table 99 add ${safeIp} 1 # ${ruleId}`,
    linux: `nft add element inet aegiscore_filter hunt_drop { ${safeIp} timeout 24h }`,
    commercial: `set address-group aegis-hunt-${tag} static [ ${safeIp}/32 ] && commit`,
  };
}

function buildSigmaYamlExport(rules: AiThreatHuntRule[]): string {
  return rules
    .map(
      (r) => `---
id: ${r.id}
title: ${r.name}
status: ${r.enabled ? 'active' : 'paused'}
level: ${r.severity}
author: AegisCore AI Agent (${r.assignedAgentRole})
platforms: [${r.targetPlatforms.join(', ')}]
mitre:
  tactic: "${r.mitreTactic}"
  technique: "${r.mitreTechnique}"
compliance: "${r.complianceRef}"
detection:
  combinator: ${r.combinator}
  conditions:
${r.conditions.map((c) => `    - field: ${c.field}\n      operator: ${c.operator}\n      value: "${c.value}"`).join('\n')}
response:
  action: ${r.action}
  auto_enforce: ${r.autoEnforce}
  confidence_threshold_pct: ${r.confidenceThresholdPct}`
    )
    .join('\n\n');
}

export const AiAgentThreatHuntRuleEngine: React.FC<AiAgentThreatHuntRuleEngineProps> = ({
  agents,
  telemetryEvents,
  firewalls,
  edrSensors,
  isAutonomousMode,
  seedEvent,
  onClearSeedEvent,
  onQuarantineIp,
  onBlockPerimeterFirewall,
  onEmitHuntTelemetryEvent,
  onTriggerPlaybookExecution,
}) => {
  const [rules, setRules] = useState<AiThreatHuntRule[]>(INITIAL_HUNT_RULES);
  const [autoHuntActive, setAutoHuntActive] = useState<boolean>(true);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [platformFilter, setPlatformFilter] = useState<'ALL' | HuntTargetPlatform>('ALL');
  const [expandedRuleId, setExpandedRuleId] = useState<string | null>(INITIAL_HUNT_RULES[0]?.id ?? null);
  const [isCreatorOpen, setIsCreatorOpen] = useState<boolean>(false);
  const [enforcedFindingIds, setEnforcedFindingIds] = useState<Record<string, boolean>>({});
  const [lastSweepUtc, setLastSweepUtc] = useState<string>(() =>
    new Date().toISOString().slice(11, 19) + 'Z'
  );
  const [sweepCount, setSweepCount] = useState<number>(1);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const seqRef = useRef<number>(0);

  // Rule creator form state
  const [draftName, setDraftName] = useState<string>('');
  const [draftDescription, setDraftDescription] = useState<string>('');
  const [draftSeverity, setDraftSeverity] = useState<'critical' | 'high' | 'medium'>('high');
  const [draftAgentRole, setDraftAgentRole] = useState<AiAgentStatus['role']>('Deep Threat Hunter');
  const [draftPlatforms, setDraftPlatforms] = useState<HuntTargetPlatform[]>([
    'OpenBSD',
    'FreeBSD',
    'Linux',
    'EDR',
  ]);
  const [draftCombinator, setDraftCombinator] = useState<'ALL' | 'ANY'>('ALL');
  const [draftField, setDraftField] = useState<HuntConditionField>('messageContains');
  const [draftOperator, setDraftOperator] = useState<HuntConditionOperator>('contains');
  const [draftValue, setDraftValue] = useState<string>('');
  const [draftSigmaMin, setDraftSigmaMin] = useState<string>('3.0');
  const [draftAction, setDraftAction] = useState<HuntAutomatedAction>('SYNTHESIZE_MULTI_OS_BLOCK');
  const [draftAutoEnforce, setDraftAutoEnforce] = useState<boolean>(false);
  const [draftMitre, setDraftMitre] = useState<string>('T1071.001 - Application Layer Protocol');

  // Prefill rule builder when operator pivots from a live telemetry event
  useEffect(() => {
    if (!seedEvent) return;
    setIsCreatorOpen(true);
    setDraftName(`Hunt: ${seedEvent.platform} ${seedEvent.proto} Anomaly (${seedEvent.device})`);
    setDraftDescription(
      `Auto-seeded hunt rule from live telemetry event ${seedEvent.id} targeting ${seedEvent.srcIp} -> ${seedEvent.dstIp}:${seedEvent.dstPort}.`
    );
    setDraftSeverity(
      seedEvent.severity === 'critical'
        ? 'critical'
        : seedEvent.severity === 'high'
        ? 'high'
        : 'medium'
    );
    setDraftPlatforms(Array.from(new Set<HuntTargetPlatform>([seedEvent.platform, 'OpenBSD', 'Linux'])));
    setDraftField('messageContains');
    setDraftOperator('contains');
    const keyword = seedEvent.message.split(' ').find((w) => w.length > 5) || seedEvent.proto;
    setDraftValue(keyword.replace(/[^a-zA-Z0-9._-]/g, ''));
    setDraftSigmaMin(seedEvent.anomalyDelta ? String(Math.max(2.0, seedEvent.anomalyDelta - 0.5)) : '2.5');
    setDraftMitre(seedEvent.mitreTechnique || 'T1071.001 - Command and Control');
    setStatusBanner(`Seeded rule composer from live telemetry event ${seedEvent.id}.`);
  }, [seedEvent]);

  // Continuous live evaluation of all enabled rules against incoming telemetry stream
  const findings = useMemo<HuntFindingRecord[]>(() => {
    const out: HuntFindingRecord[] = [];
    for (const rule of rules) {
      if (!rule.enabled) continue;
      const matched = evaluateRuleAgainstEvents(rule, telemetryEvents);
      if (matched.length === 0) continue;

      const platforms = Array.from(new Set(matched.map((e) => e.platform)));
      const devices = Array.from(new Set(matched.map((e) => e.device)));
      const maxSigma = matched.reduce((m, e) => Math.max(m, e.anomalyDelta ?? 0), 0);
      const topIp = matched[0]?.srcIp || '0.0.0.0';
      const findingId = `FND-${rule.id}-${topIp}`;

      out.push({
        findingId,
        ruleId: rule.id,
        ruleName: rule.name,
        severity: rule.severity,
        agentRole: rule.assignedAgentRole,
        detectedAtUtc: normalizeToZuluStamp(matched[0].timestamp),
        matchedEvents: matched,
        affectedPlatforms: platforms,
        affectedDevices: devices,
        topSourceIp: topIp,
        maxSigma,
        recommendedAction: rule.action,
        enforced: Boolean(enforcedFindingIds[findingId]),
        mitreTechnique: rule.mitreTechnique,
        mitreTactic: rule.mitreTactic,
        complianceRef: rule.complianceRef,
      });
    }
    return out.sort((a, b) => {
      const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      if (sevDiff !== 0) return sevDiff;
      return b.matchedEvents.length - a.matchedEvents.length;
    });
  }, [rules, telemetryEvents, enforcedFindingIds]);

  // Periodic background sweep heartbeat when Auto-Hunt is enabled
  useEffect(() => {
    if (!autoHuntActive) return;
    const timer = window.setInterval(() => {
      setLastSweepUtc(new Date().toISOString().slice(11, 19) + 'Z');
      setSweepCount((c) => c + 1);
    }, 6000);
    return () => window.clearInterval(timer);
  }, [autoHuntActive]);

  const filteredRules = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return rules.filter((r) => {
      const matchesPlatform =
        platformFilter === 'ALL' || r.targetPlatforms.includes(platformFilter);
      const matchesQuery =
        !q ||
        r.id.toLowerCase().includes(q) ||
        r.name.toLowerCase().includes(q) ||
        r.description.toLowerCase().includes(q) ||
        r.mitreTechnique.toLowerCase().includes(q) ||
        r.assignedAgentRole.toLowerCase().includes(q);
      return matchesPlatform && matchesQuery;
    });
  }, [rules, searchQuery, platformFilter]);

  const activeRuleCount = rules.filter((r) => r.enabled).length;
  const totalMatchedEvents = findings.reduce((sum, f) => sum + f.matchedEvents.length, 0);
  const coveredPlatformsCount = useMemo(() => {
    const set = new Set<HuntTargetPlatform>();
    rules.filter((r) => r.enabled).forEach((r) => r.targetPlatforms.forEach((p) => set.add(p)));
    return set.size;
  }, [rules]);

  const handleToggleRule = (ruleId: string) => {
    setRules((prev) =>
      prev.map((r) => (r.id === ruleId ? { ...r, enabled: !r.enabled } : r))
    );
  };

  const handleToggleAutoEnforce = (ruleId: string) => {
    setRules((prev) =>
      prev.map((r) => (r.id === ruleId ? { ...r, autoEnforce: !r.autoEnforce } : r))
    );
  };

  const handleDeleteRule = (ruleId: string) => {
    setRules((prev) => prev.filter((r) => r.id !== ruleId));
    if (expandedRuleId === ruleId) {
      setExpandedRuleId(null);
    }
    setStatusBanner(`Removed hunt rule ${ruleId} from multi-OS engine.`);
  };

  const handleToggleDraftPlatform = (plat: HuntTargetPlatform) => {
    setDraftPlatforms((prev) =>
      prev.includes(plat) ? prev.filter((p) => p !== plat) : [...prev, plat]
    );
  };

  const handleCreateRule = (e: React.FormEvent) => {
    e.preventDefault();
    if (!draftName.trim()) return;

    const maxNumericId = rules.reduce((max, r) => {
      const m = /(\d+)$/.exec(r.id);
      return m ? Math.max(max, Number(m[1])) : max;
    }, 0);
    const newId = `HR-MOS-${String(maxNumericId + 1).padStart(3, '0')}`;
    const conditions: HuntRuleCondition[] = [];
    if (draftValue.trim()) {
      conditions.push({
        id: `c-${Date.now()}-${++seqRef.current}`,
        field: draftField,
        operator: draftOperator,
        value: draftValue.trim(),
      });
    }
    const sigmaNum = Number(draftSigmaMin);
    if (!Number.isNaN(sigmaNum) && sigmaNum > 0) {
      conditions.push({
        id: `c-${Date.now()}-${++seqRef.current}`,
        field: 'anomalyDelta',
        operator: 'gte',
        value: String(sigmaNum),
      });
    }
    if (conditions.length === 0) {
      conditions.push({
        id: `c-${Date.now()}-${++seqRef.current}`,
        field: 'severity',
        operator: 'gte',
        value: draftSeverity,
      });
    }

    const newRule: AiThreatHuntRule = {
      id: newId,
      name: draftName.trim(),
      description:
        draftDescription.trim() ||
        `Automated AI threat-hunting rule targeting ${draftPlatforms.join(', ')} telemetry streams.`,
      enabled: true,
      autoEnforce: draftAutoEnforce,
      severity: draftSeverity,
      assignedAgentRole: draftAgentRole,
      targetPlatforms: draftPlatforms.length > 0 ? draftPlatforms : ['OpenBSD', 'Linux'],
      combinator: draftCombinator,
      conditions,
      action: draftAction,
      mitreTechnique: draftMitre.trim() || 'T1071.001 - Application Layer Protocol',
      mitreTactic: 'Discovery & Detection',
      complianceRef: 'NIST CSF DE.CM-01 · NIS2 Art. 21',
      confidenceThresholdPct: 87,
      cooldownSeconds: 60,
      hitCount: 0,
    };

    setRules((prev) => [newRule, ...prev]);
    setExpandedRuleId(newId);
    setIsCreatorOpen(false);
    setDraftName('');
    setDraftDescription('');
    setDraftValue('');
    onClearSeedEvent?.();
    setStatusBanner(`Deployed AI threat-hunting rule ${newId} across ${newRule.targetPlatforms.length} OS platforms.`);
  };

  const handleRunImmediateSweep = () => {
    const nowUtc = new Date().toISOString().slice(11, 19) + 'Z';
    setLastSweepUtc(nowUtc);
    setSweepCount((c) => c + 1);

    const topFinding = findings[0];
    if (onEmitHuntTelemetryEvent) {
      const targetDevice =
        topFinding?.affectedDevices[0] ||
        firewalls[0]?.name ||
        'obsd-gw-edge-alpha';
      const targetPlat = topFinding?.affectedPlatforms[0] || 'OpenBSD';
      const srcIp = topFinding?.topSourceIp || '185.220.101.45';
      onEmitHuntTelemetryEvent({
        id: `evt-hunt-${Date.now()}-${++seqRef.current}`,
        timestamp: nowUtc.replace('Z', '.140'),
        device: targetDevice,
        platform: targetPlat,
        severity: topFinding ? topFinding.severity : 'medium',
        srcIp,
        srcPort: 51820,
        dstIp: '10.42.0.10',
        dstPort: 443,
        proto: 'TLS',
        action: topFinding ? 'ALERT' : 'PASS',
        message: topFinding
          ? `[AI Hunt Engine · ${topFinding.ruleId}] Correlated ${topFinding.matchedEvents.length} multi-OS match(es) across ${topFinding.affectedPlatforms.join('/')} (max +${topFinding.maxSigma.toFixed(1)}σ)`
          : `[AI Hunt Engine] Sweep #${sweepCount + 1} completed across ${firewalls.length} firewalls & ${edrSensors.length} EDR sensors — ${activeRuleCount} rules active`,
        mitreTactic: topFinding?.mitreTactic || 'Command and Control',
        mitreTechnique: topFinding?.mitreTechnique || 'T1071.001 - Automated AI Hunt Sweep',
        anomalyDelta: topFinding ? Math.max(3.4, topFinding.maxSigma) : 1.2,
      });
    }

    setStatusBanner(
      `Completed Multi-OS Hunt Sweep #${sweepCount + 1} at ${nowUtc}: ${findings.length} active rule trigger(s) matching ${totalMatchedEvents} telemetry events.`
    );
  };

  const handleEnforceFinding = (finding: HuntFindingRecord) => {
    setEnforcedFindingIds((prev) => ({ ...prev, [finding.findingId]: true }));
    setRules((prev) =>
      prev.map((r) =>
        r.id === finding.ruleId
          ? {
              ...r,
              hitCount: r.hitCount + finding.matchedEvents.length,
              lastTriggeredUtc: new Date().toISOString().slice(11, 19) + 'Z',
            }
          : r
      )
    );

    if (finding.recommendedAction === 'TRIGGER_SOAR_PLAYBOOK' && onTriggerPlaybookExecution) {
      onTriggerPlaybookExecution();
    } else if (onBlockPerimeterFirewall) {
      onBlockPerimeterFirewall({
        indicator: finding.topSourceIp,
        severity: finding.severity,
        reason: `AI Hunt Rule [${finding.ruleId}]: ${finding.ruleName} (${finding.affectedPlatforms.join('/')})`,
        sourceSystem: `AI Hunt Engine (${finding.agentRole})`,
      });
    } else if (onQuarantineIp) {
      onQuarantineIp(finding.topSourceIp);
    }

    setStatusBanner(
      `Enforced ${ACTION_LABELS[finding.recommendedAction]} for ${finding.topSourceIp} (${finding.ruleId}) across ${finding.affectedPlatforms.join(', ')}.`
    );
  };

  const handleCopyText = (key: string, value: string) => {
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(value).catch(() => {});
    }
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 2000);
  };

  const handleExportRules = (format: 'json' | 'yaml') => {
    const today = new Date().toISOString().slice(0, 10);
    const content =
      format === 'json' ? JSON.stringify(rules, null, 2) : buildSigmaYamlExport(rules);
    const mime =
      format === 'json' ? 'application/json;charset=utf-8;' : 'text/yaml;charset=utf-8;';
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-ai-hunt-rules-${today}.${format === 'json' ? 'json' : 'yml'}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setStatusBanner(`Exported ${rules.length} multi-OS threat-hunting rules (.${format === 'json' ? 'json' : 'yml'}).`);
  };

  return (
    <section
      aria-label="AI Agent Automated Threat-Hunting Rule Engine"
      className="space-y-5"
    >
      {/* Engine Header & Controls */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1.5 max-w-3xl">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="font-semibold text-cyan-400">AI Agent Rule Engine</span>
            <span aria-hidden="true">·</span>
            <span>Automated Multi-OS Threat Hunting</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-300">
              Sweep #{sweepCount} · {lastSweepUtc}
            </span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-slate-100 tracking-tight text-balance">
            Autonomous Multi-OS Threat-Hunting &amp; Containment Rule Engine
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
            Evaluates live kernel, firewall, EDR, and HSM telemetry across OpenBSD PF, FreeBSD IPFW, Linux eBPF/nftables, Palo Alto PAN-OS, Fortinet FortiGate, and Cisco FTD — synthesizing deterministic containment rules and dispatching automated responses.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setAutoHuntActive((v) => !v)}
            className={`px-3 py-2 rounded-lg border text-xs font-mono font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer ${
              autoHuntActive
                ? 'bg-emerald-950/70 border-emerald-700/80 text-emerald-300 hover:bg-emerald-950'
                : 'bg-slate-800 border-slate-700 text-slate-300 hover:bg-slate-700'
            }`}
          >
            {autoHuntActive ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{autoHuntActive ? 'Auto-Hunt Active' : 'Auto-Hunt Paused'}</span>
          </button>

          <button
            type="button"
            onClick={handleRunImmediateSweep}
            className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Run Multi-OS Hunt Sweep</span>
          </button>

          <button
            type="button"
            onClick={() => setIsCreatorOpen((v) => !v)}
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs font-mono font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400" />
            <span>{isCreatorOpen ? 'Close Rule Composer' : 'New Hunt Rule'}</span>
          </button>

          <button
            type="button"
            onClick={() => handleExportRules('yaml')}
            className="px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 text-xs font-mono inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
            title="Export active rules in Sigma-compatible YAML format"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export YAML</span>
          </button>
        </div>
      </div>

      {/* Live Status Notice */}
      {statusBanner && (
        <div
          role="status"
          className="bg-slate-900 border border-cyan-800/70 rounded-lg px-4 py-2.5 flex items-center justify-between gap-3 text-xs font-mono text-slate-200"
        >
          <span className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>{statusBanner}</span>
          </span>
          <button
            type="button"
            onClick={() => setStatusBanner(null)}
            className="text-slate-400 hover:text-slate-200 whitespace-nowrap cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 4-Column Operational KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-xs text-slate-400">Active Hunt Rules</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-cyan-300">
            {activeRuleCount} / {rules.length}
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            {rules.filter((r) => r.enabled && r.autoEnforce).length} auto-enforcing · {isAutonomousMode ? 'SOAR Auto' : 'Supervised'}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-xs text-slate-400">Live Telemetry Triggers</div>
          <div className={`text-2xl font-bold font-mono tabular-nums ${findings.length > 0 ? 'text-amber-300' : 'text-emerald-400'}`}>
            {findings.length} rules
          </div>
          <div className="text-[11px] font-mono text-slate-400 tabular-nums">
            {totalMatchedEvents} matched events · {telemetryEvents.length} buffered
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-xs text-slate-400">Multi-OS Coverage</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400">
            {coveredPlatformsCount} / {ALL_PLATFORMS.length}
          </div>
          <div className="text-[11px] font-mono text-slate-400 tabular-nums">
            {firewalls.length} firewalls · {edrSensors.length} EDR sensors
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-xs text-slate-400">Assigned AI Agents</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-100">
            {agents.length} active
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            Mean confidence {agents.length > 0 ? Math.round(agents.reduce((s, a) => s + a.modelConfidence, 0) / agents.length) : 94}%
          </div>
        </div>
      </div>

      {/* Collapsible New Hunt Rule Composer */}
      {isCreatorOpen && (
        <form
          onSubmit={handleCreateRule}
          className="bg-slate-900 border border-cyan-800/60 rounded-xl p-5 space-y-4"
        >
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Sliders className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-bold text-slate-100">
                Compose Automated Multi-OS Threat-Hunting Rule
              </h3>
            </div>
            <button
              type="button"
              onClick={() => {
                setIsCreatorOpen(false);
                onClearSeedEvent?.();
              }}
              className="text-xs font-mono text-slate-400 hover:text-slate-200 cursor-pointer"
            >
              Cancel
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="md:col-span-2 space-y-1.5">
              <label htmlFor="hunt-rule-name" className="text-xs font-medium text-slate-300 block">
                Rule Title
              </label>
              <input
                id="hunt-rule-name"
                type="text"
                required
                value={draftName}
                onChange={(e) => setDraftName(e.target.value)}
                placeholder="e.g. Cross-OS Reverse Shell & Kerberoasting Beacon Hunt"
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hunt-rule-agent" className="text-xs font-medium text-slate-300 block">
                Assigned AI Agent
              </label>
              <select
                id="hunt-rule-agent"
                value={draftAgentRole}
                onChange={(e) => setDraftAgentRole(e.target.value as AiAgentStatus['role'])}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="Deep Threat Hunter">Deep Threat Hunter</option>
                <option value="Predictive Behavioral Modeler">Predictive Behavioral Modeler</option>
                <option value="Log & Packet Collector">Log &amp; Packet Collector</option>
                <option value="SOAR Autonomous Responder">SOAR Autonomous Responder</option>
              </select>
            </div>
          </div>

          <div className="space-y-1.5">
            <span className="text-xs font-medium text-slate-300 block">
              Target Multi-OS Infrastructure Scope
            </span>
            <div className="flex flex-wrap gap-1.5">
              {ALL_PLATFORMS.map((plat) => {
                const active = draftPlatforms.includes(plat);
                return (
                  <button
                    key={plat}
                    type="button"
                    onClick={() => handleToggleDraftPlatform(plat)}
                    className={`px-2.5 py-1 rounded-md text-xs font-mono border transition-colors cursor-pointer whitespace-nowrap ${
                      active
                        ? 'bg-cyan-950 border-cyan-600 text-cyan-200 font-semibold'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {plat}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
            <div className="space-y-1.5">
              <label htmlFor="hunt-field" className="text-xs font-medium text-slate-300 block">
                Match Field
              </label>
              <select
                id="hunt-field"
                value={draftField}
                onChange={(e) => setDraftField(e.target.value as HuntConditionField)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="messageContains">Telemetry Message / Process</option>
                <option value="proto">Protocol (TCP/UDP/TLS/DNS/SSH)</option>
                <option value="dstPort">Destination Port</option>
                <option value="severity">Severity Level</option>
                <option value="action">Firewall Action</option>
                <option value="mitreTactic">MITRE Tactic</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hunt-op" className="text-xs font-medium text-slate-300 block">
                Operator
              </label>
              <select
                id="hunt-op"
                value={draftOperator}
                onChange={(e) => setDraftOperator(e.target.value as HuntConditionOperator)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="contains">Contains</option>
                <option value="eq">Equals</option>
                <option value="gte">Greater or Equal</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hunt-value" className="text-xs font-medium text-slate-300 block">
                Pattern / Value
              </label>
              <input
                id="hunt-value"
                type="text"
                value={draftValue}
                onChange={(e) => setDraftValue(e.target.value)}
                placeholder="e.g. memfd, TLS, 443, brute"
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hunt-sigma" className="text-xs font-medium text-slate-300 block">
                Min Anomaly Sigma (σ)
              </label>
              <input
                id="hunt-sigma"
                type="number"
                step="0.1"
                min="0"
                max="10"
                value={draftSigmaMin}
                onChange={(e) => setDraftSigmaMin(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hunt-combinator" className="text-xs font-medium text-slate-300 block">
                Logic Gate
              </label>
              <select
                id="hunt-combinator"
                value={draftCombinator}
                onChange={(e) => setDraftCombinator(e.target.value as 'ALL' | 'ANY')}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="ALL">Match ALL Conditions (AND)</option>
                <option value="ANY">Match ANY Condition (OR)</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="space-y-1.5">
              <label htmlFor="hunt-action" className="text-xs font-medium text-slate-300 block">
                Automated Response Action
              </label>
              <select
                id="hunt-action"
                value={draftAction}
                onChange={(e) => setDraftAction(e.target.value as HuntAutomatedAction)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                {Object.entries(ACTION_LABELS).map(([k, label]) => (
                  <option key={k} value={k}>
                    {label}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hunt-severity" className="text-xs font-medium text-slate-300 block">
                Finding Severity
              </label>
              <select
                id="hunt-severity"
                value={draftSeverity}
                onChange={(e) => setDraftSeverity(e.target.value as 'critical' | 'high' | 'medium')}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="hunt-mitre" className="text-xs font-medium text-slate-300 block">
                MITRE ATT&amp;CK Reference
              </label>
              <input
                id="hunt-mitre"
                type="text"
                value={draftMitre}
                onChange={(e) => setDraftMitre(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800">
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={draftAutoEnforce}
                onChange={(e) => setDraftAutoEnforce(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950 text-cyan-400 focus:ring-cyan-500"
              />
              <span>Enable autonomous enforcement when SOAR autonomous mode is active</span>
            </label>

            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold transition-colors cursor-pointer"
            >
              Deploy Hunt Rule
            </button>
          </div>
        </form>
      )}

      {/* Main Two-Column Engine Workspace: Live Findings & Rule Catalog */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left 7 Cols: Multi-OS Rule Catalog */}
        <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Layers className="w-4 h-4 text-cyan-400" />
                <span>Multi-OS Hunting Rule Repository ({filteredRules.length})</span>
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Toggle rules, inspect condition logic, or copy synthesized OpenBSD, FreeBSD, Linux, and commercial NGFW block directives.
              </p>
            </div>

            <div className="flex items-center gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search rules or MITRE..."
                  className="bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-48"
                />
              </div>
              <button
                type="button"
                onClick={() => handleExportRules('json')}
                className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-xs font-mono text-slate-300 cursor-pointer whitespace-nowrap"
              >
                JSON
              </button>
            </div>
          </div>

          {/* OS Filter Bar */}
          <div className="flex flex-wrap items-center gap-1.5 text-xs font-mono">
            {(['ALL', ...ALL_PLATFORMS] as const).map((plat) => (
              <button
                key={plat}
                type="button"
                onClick={() => setPlatformFilter(plat)}
                className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  platformFilter === plat
                    ? 'bg-slate-800 text-cyan-300 font-semibold border border-cyan-800/70'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {plat}
              </button>
            ))}
          </div>

          {/* Rules List */}
          {filteredRules.length === 0 ? (
            <div className="p-8 text-center border border-dashed border-slate-800 rounded-lg space-y-2">
              <p className="text-sm font-semibold text-slate-300">No hunting rules match your filter</p>
              <p className="text-xs text-slate-400">
                Clear the search filter or compose a new rule targeting {platformFilter === 'ALL' ? 'your multi-OS infrastructure' : platformFilter}.
              </p>
              <button
                type="button"
                onClick={() => {
                  setSearchQuery('');
                  setPlatformFilter('ALL');
                }}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-mono text-cyan-300 cursor-pointer"
              >
                Reset Filters
              </button>
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80 border border-slate-800 rounded-lg overflow-hidden">
              {filteredRules.map((rule) => {
                const liveHits = evaluateRuleAgainstEvents(rule, telemetryEvents).length;
                const isExpanded = expandedRuleId === rule.id;
                const sampleFinding = findings.find((f) => f.ruleId === rule.id);
                const multiOsCmds = synthesizeMultiOsCommands(
                  sampleFinding?.topSourceIp || '185.220.101.45',
                  rule.id
                );

                return (
                  <div
                    key={rule.id}
                    className={`p-4 transition-colors ${
                      rule.enabled ? 'bg-slate-950/50' : 'bg-slate-950/20 opacity-70'
                    }`}
                  >
                    <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                      <div className="space-y-1.5 min-w-0">
                        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                          <span className="text-cyan-400 font-bold">{rule.id}</span>
                          <span className="text-slate-600" aria-hidden="true">·</span>
                          <span
                            className={`font-bold uppercase ${
                              rule.severity === 'critical'
                                ? 'text-rose-400'
                                : rule.severity === 'high'
                                ? 'text-amber-300'
                                : 'text-sky-300'
                            }`}
                          >
                            {rule.severity}
                          </span>
                          <span className="text-slate-600" aria-hidden="true">·</span>
                          <span className="text-slate-300">{rule.assignedAgentRole}</span>
                          <span className="text-slate-600" aria-hidden="true">·</span>
                          <span className={liveHits > 0 ? 'text-amber-300 font-semibold tabular-nums' : 'text-slate-400 tabular-nums'}>
                            {liveHits} live match{liveHits === 1 ? '' : 'es'}
                          </span>
                        </div>

                        <button
                          type="button"
                          onClick={() => setExpandedRuleId(isExpanded ? null : rule.id)}
                          className="text-left text-sm font-semibold text-slate-100 hover:text-cyan-300 transition-colors cursor-pointer flex items-center gap-1.5"
                        >
                          <span>{rule.name}</span>
                          {isExpanded ? (
                            <ChevronUp className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          ) : (
                            <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          )}
                        </button>

                        <p className="text-xs text-slate-400 leading-relaxed">
                          {rule.description}
                        </p>

                        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] font-mono text-slate-400 pt-0.5">
                          <span className="text-slate-300">OS: {rule.targetPlatforms.join(' / ')}</span>
                          <span aria-hidden="true">·</span>
                          <span>{rule.mitreTechnique}</span>
                          <span aria-hidden="true">·</span>
                          <span className="text-emerald-400">{ACTION_LABELS[rule.action]}</span>
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => handleToggleRule(rule.id)}
                          className={`px-2.5 py-1 rounded-md border text-[11px] font-mono font-semibold cursor-pointer whitespace-nowrap ${
                            rule.enabled
                              ? 'bg-emerald-950/60 border-emerald-700/70 text-emerald-300'
                              : 'bg-slate-900 border-slate-700 text-slate-400'
                          }`}
                        >
                          {rule.enabled ? 'Enabled' : 'Paused'}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleToggleAutoEnforce(rule.id)}
                          className={`px-2.5 py-1 rounded-md border text-[11px] font-mono cursor-pointer whitespace-nowrap ${
                            rule.autoEnforce
                              ? 'bg-cyan-950/60 border-cyan-700/70 text-cyan-300'
                              : 'bg-slate-900 border-slate-800 text-slate-400'
                          }`}
                          title="Toggle automatic enforcement vs operator approval"
                        >
                          {rule.autoEnforce ? 'Auto' : 'Manual'}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeleteRule(rule.id)}
                          className="p-1.5 rounded-md bg-slate-900 hover:bg-rose-950/60 border border-slate-800 hover:border-rose-800 text-slate-400 hover:text-rose-300 transition-colors cursor-pointer"
                          title="Delete hunt rule"
                          aria-label={`Delete ${rule.id}`}
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>

                    {isExpanded && (
                      <div className="mt-3 pt-3 border-t border-slate-800/80 space-y-3">
                        <div className="text-[11px] font-mono text-slate-300 space-y-1">
                          <div className="text-slate-400">
                            Detection Predicate ({rule.combinator}) · Compliance: {rule.complianceRef}
                          </div>
                          <div className="flex flex-wrap gap-2 pt-0.5">
                            {rule.conditions.map((c) => (
                              <code
                                key={c.id}
                                className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-cyan-300 text-[11px]"
                              >
                                {c.field} {c.operator} &quot;{c.value}&quot;
                              </code>
                            ))}
                          </div>
                        </div>

                        <div className="space-y-1.5">
                          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                            <span className="flex items-center gap-1.5">
                              <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                              <span>Synthesized Multi-OS Enforcement Directives</span>
                            </span>
                            <button
                              type="button"
                              onClick={() =>
                                handleCopyText(
                                  rule.id,
                                  Object.values(multiOsCmds).join('\n')
                                )
                              }
                              className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 cursor-pointer"
                            >
                              {copiedKey === rule.id ? (
                                <>
                                  <Check className="w-3 h-3" />
                                  <span>Copied</span>
                                </>
                              ) : (
                                <>
                                  <Copy className="w-3 h-3" />
                                  <span>Copy All</span>
                                </>
                              )}
                            </button>
                          </div>

                          <div className="grid grid-cols-1 gap-1.5 font-mono text-[11px]">
                            <div className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 text-slate-200 overflow-x-auto whitespace-nowrap">
                              <span className="text-cyan-400 mr-2">OpenBSD PF:</span>
                              {multiOsCmds.openbsd}
                            </div>
                            <div className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 text-slate-200 overflow-x-auto whitespace-nowrap">
                              <span className="text-emerald-400 mr-2">FreeBSD IPFW:</span>
                              {multiOsCmds.freebsd}
                            </div>
                            <div className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 text-slate-200 overflow-x-auto whitespace-nowrap">
                              <span className="text-amber-300 mr-2">Linux nftables:</span>
                              {multiOsCmds.linux}
                            </div>
                            <div className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 text-slate-200 overflow-x-auto whitespace-nowrap">
                              <span className="text-purple-300 mr-2">PAN-OS / NGFW:</span>
                              {multiOsCmds.commercial}
                            </div>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Right 5 Cols: Real-Time Automated Threat Hunt Findings */}
        <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Crosshair className="w-4 h-4 text-amber-400" />
                <span>Live Multi-OS Hunt Findings ({findings.length})</span>
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Real-time rule correlations evaluated continuously against the active telemetry stream.
              </p>
            </div>
          </div>

          {findings.length === 0 ? (
            <div className="p-8 text-center border border-dashed border-slate-800 rounded-lg space-y-2">
              <ShieldCheck className="w-6 h-6 text-emerald-400 mx-auto" />
              <p className="text-sm font-semibold text-slate-200">No Active Hunt Detections</p>
              <p className="text-xs text-slate-400">
                All enabled multi-OS rules are monitoring live telemetry. Trigger a sweep or inject an attack scenario from SOC Overview to test automated hunting.
              </p>
              <button
                type="button"
                onClick={handleRunImmediateSweep}
                className="px-3 py-1.5 rounded-lg bg-cyan-950 border border-cyan-800 text-xs font-mono text-cyan-300 hover:bg-cyan-900 cursor-pointer"
              >
                Run Hunt Sweep Now
              </button>
            </div>
          ) : (
            <div className="space-y-3 max-h-[680px] overflow-y-auto pr-1">
              {findings.map((finding, idx) => (
                <div
                  key={finding.findingId}
                  style={{ '--node-enter-delay': `${Math.min(idx * 45, 220)}ms` } as React.CSSProperties}
                  className={`telemetry-stream-node-enter rounded-lg border p-3.5 space-y-2.5 ${
                    finding.enforced
                      ? 'bg-emerald-950/20 border-emerald-800/70'
                      : finding.severity === 'critical'
                      ? 'bg-rose-950/20 border-rose-800/75'
                      : 'bg-slate-950/70 border-slate-800'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="space-y-0.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
                        <span className="text-cyan-400 font-bold">{finding.ruleId}</span>
                        <span className="text-slate-600" aria-hidden="true">·</span>
                        <span
                          className={`uppercase font-bold ${
                            finding.severity === 'critical'
                              ? 'text-rose-400'
                              : finding.severity === 'high'
                              ? 'text-amber-300'
                              : 'text-sky-300'
                          }`}
                        >
                          {finding.severity}
                        </span>
                        <span className="text-slate-600" aria-hidden="true">·</span>
                        <span className="text-slate-400 tabular-nums">{finding.detectedAtUtc}</span>
                      </div>
                      <div className="text-xs font-semibold text-slate-100">
                        {finding.ruleName}
                      </div>
                    </div>

                    <span className="font-mono text-[11px] tabular-nums text-amber-300 shrink-0 font-bold">
                      {finding.matchedEvents.length} hit{finding.matchedEvents.length === 1 ? '' : 's'}
                    </span>
                  </div>

                  <div className="grid grid-cols-2 gap-2 text-[11px] font-mono text-slate-300 pt-1 border-t border-slate-800/70">
                    <div>
                      <span className="text-slate-500">Top Source: </span>
                      <span className="text-slate-100 tabular-nums">{finding.topSourceIp}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Peak Sigma: </span>
                      <span className="text-amber-300 tabular-nums">
                        {finding.maxSigma > 0 ? `+${finding.maxSigma.toFixed(1)}σ` : 'Signature'}
                      </span>
                    </div>
                    <div className="col-span-2 truncate">
                      <span className="text-slate-500">OS Fleet: </span>
                      <span className="text-cyan-300">{finding.affectedPlatforms.join(' · ')}</span>
                    </div>
                    <div className="col-span-2 truncate">
                      <span className="text-slate-500">Nodes: </span>
                      <span className="text-slate-200">{finding.affectedDevices.slice(0, 3).join(', ')}</span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/70">
                    <span className="text-[11px] font-mono text-slate-400 flex items-center gap-1">
                      <Bot className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                      <span>{finding.agentRole}</span>
                    </span>

                    <button
                      type="button"
                      disabled={finding.enforced}
                      onClick={() => handleEnforceFinding(finding)}
                      className={`px-3 py-1.5 rounded-md text-[11px] font-mono font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer ${
                        finding.enforced
                          ? 'bg-emerald-950/60 border border-emerald-700/70 text-emerald-300 cursor-default'
                          : 'bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold'
                      }`}
                    >
                      {finding.enforced ? (
                        <>
                          <ShieldCheck className="w-3.5 h-3.5" />
                          <span>Enforced Across Fleet</span>
                        </>
                      ) : (
                        <>
                          <Zap className="w-3.5 h-3.5" />
                          <span>{ACTION_LABELS[finding.recommendedAction]}</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Fleet Sensor & Firewall Coverage Footer */}
          <div className="pt-3 border-t border-slate-800 flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span className="flex items-center gap-1.5">
              <FileCode2 className="w-3.5 h-3.5 text-cyan-400" />
              <span>Multi-OS Rule Synthesis Engine</span>
            </span>
            <span className="tabular-nums text-slate-300">
              {firewalls.length} GW · {edrSensors.length} EDR
            </span>
          </div>
        </div>
      </div>
    </section>
  );
};
