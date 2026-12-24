import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FlaskConical,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  X,
  ListChecks,
} from 'lucide-react';
import { FirewallNode } from '../types/security';

export interface DryRunEvaluableRule {
  id: string;
  name: string;
  sourceSubnet: string;
  destSubnet: string;
  protocolPorts: string;
  action: string;
  status: 'ENFORCING' | 'AUDIT_ONLY' | 'DISABLED';
  identityRequirement?: string;
  mitreBlocked?: string;
  zoneLabel?: string;
}

export type DryRunProtocol = 'TCP' | 'UDP' | 'ICMP';
export type DryRunIdentityPosture =
  | 'UNATTESTED'
  | 'SPIFFE_MTLS_TPM'
  | 'EAP_TLS_8021X'
  | 'PAM_FOUR_EYES';

export interface SamplePacketPayload {
  id: string;
  label: string;
  tag: string;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  protocol: DryRunProtocol;
  identity: DryRunIdentityPosture;
  payloadSummary: string;
  payloadHex: string;
}

export interface RuleEvalStep {
  ruleId: string;
  ruleName: string;
  action: string;
  status: 'ENFORCING' | 'AUDIT_ONLY' | 'DISABLED';
  outcome: 'SKIPPED_DISABLED' | 'NO_MATCH' | 'AUDIT_HIT' | 'MATCHED_TERMINAL';
  reason: string;
  evalMicros: number;
}

export interface DryRunSimulationResult {
  runId: string;
  evaluatedAtUtc: string;
  verdict: 'ALLOW' | 'DENY' | 'DROP_OPCODE' | 'QUARANTINE' | 'RATE_LIMIT' | 'IMPLICIT_DENY';
  verdictLabel: string;
  matchedRuleId: string | null;
  matchedRuleName: string | null;
  auditRuleIds: string[];
  totalMicros: number;
  steps: RuleEvalStep[];
  packet: SamplePacketPayload;
}

export const SAMPLE_PACKET_PAYLOADS: SamplePacketPayload[] = [
  {
    id: 'pkt-smb-lateral',
    label: 'IT→OT Lateral SMB Pivot',
    tag: 'TCP 445 · Lateral',
    srcIp: '10.42.10.44',
    srcPort: 51822,
    dstIp: '172.20.40.18',
    dstPort: 445,
    protocol: 'TCP',
    identity: 'UNATTESTED',
    payloadSummary: 'SMB2 Negotiate Protocol Request (IPC$ lateral movement probe)',
    payloadHex: '00 00 00 4c fe 53 4d 42 40 00 00 00 00 00 00 00 00 00 01 00',
  },
  {
    id: 'pkt-opcua-mtls',
    label: 'Brokered OPC-UA mTLS',
    tag: 'TCP 4840 · PQC',
    srcIp: '10.42.10.12',
    srcPort: 49104,
    dstIp: '172.20.40.5',
    dstPort: 4840,
    protocol: 'TCP',
    identity: 'SPIFFE_MTLS_TPM',
    payloadSummary: 'OPC-UA OpenSecureChannel · TLS 1.3 + ML-KEM-768 + SPIFFE SVID',
    payloadHex: '4f 50 4e 46 84 00 00 00 16 03 03 01 20 01 00 01 1c 03 03 7f',
  },
  {
    id: 'pkt-modbus-write',
    label: 'Modbus/TCP Write FC06',
    tag: 'TCP 502 · ICS DPI',
    srcIp: '10.42.35.19',
    srcPort: 53110,
    dstIp: '172.20.90.11',
    dstPort: 502,
    protocol: 'TCP',
    identity: 'UNATTESTED',
    payloadSummary: 'Modbus/TCP FC 0x06 Write Single Register (Coil Breaker Trip Attempt)',
    payloadHex: '00 01 00 00 00 06 01 06 00 0a 00 ff 00 00 00 00',
  },
  {
    id: 'pkt-ot-reverse-c2',
    label: 'OT→IT Reverse C2 Beacon',
    tag: 'TCP 443 · Egress',
    srcIp: '172.20.40.22',
    srcPort: 41902,
    dstIp: '10.42.88.5',
    dstPort: 443,
    protocol: 'TCP',
    identity: 'UNATTESTED',
    payloadSummary: 'Unsolicited OT Historian outbound TLS beacon to Corporate IT VLAN',
    payloadHex: '16 03 01 00 a5 01 00 00 a1 03 03 9b 44 10 c2 7e 88 21 04 5a',
  },
  {
    id: 'pkt-wifi-scan',
    label: 'Campus Wi-Fi RDP/SMB Scan',
    tag: 'TCP 445 · Wi-Fi',
    srcIp: '10.42.81.105',
    srcPort: 60412,
    dstIp: '10.42.10.21',
    dstPort: 445,
    protocol: 'TCP',
    identity: 'UNATTESTED',
    payloadSummary: 'Guest Wi-Fi SYN burst targeting internal L3.5 jump host SMB port',
    payloadHex: '45 00 00 3c 1c 46 40 00 40 06 b1 e6 0a 2a 51 69 0a 2a 0a 15',
  },
];

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    acc = ((acc << 8) | octet) >>> 0;
  }
  return acc >>> 0;
}

function ipMatchesCidr(ip: string, cidrRaw: string): boolean {
  const trimmed = cidrRaw.trim().toLowerCase();
  if (!trimmed || trimmed === 'any' || trimmed === '0.0.0.0/0' || trimmed === '*') {
    return true;
  }
  const ipNum = ipv4ToUint32(ip);
  if (ipNum === null) return false;

  const [netStr, prefixStr] = trimmed.split('/');
  const netNum = ipv4ToUint32(netStr);
  if (netNum === null) return false;

  const prefix = prefixStr !== undefined ? Number(prefixStr) : 32;
  if (!Number.isFinite(prefix) || prefix < 0 || prefix > 32) return false;
  if (prefix === 0) return true;

  const mask = (~0 << (32 - prefix)) >>> 0;
  return ((ipNum & mask) >>> 0) === ((netNum & mask) >>> 0);
}

function protocolAndPortMatches(
  pktProto: DryRunProtocol,
  pktDstPort: number,
  ruleProtoSpec: string
): { matched: boolean; reason: string } {
  const spec = ruleProtoSpec.toUpperCase();

  // Wildcard rule
  if (spec.startsWith('ANY') || spec.includes('ALL PORTS')) {
    return { matched: true, reason: `Matches ANY (${pktProto}/${pktDstPort})` };
  }

  // Extract explicit protocols mentioned in spec
  const hasTcp = /\b(TCP|HTTPS|TLS|SSH|SMB|RDP|OPC-UA|MODBUS|IEC-104|DNP3|BGP|HTTP|MTLS)\b/.test(spec);
  const hasUdp = /\b(UDP|QUIC|DNS|WIREGUARD|WG|NTP|SNMP|VXLAN)\b/.test(spec);
  const hasIcmp = /\bICMP\b/.test(spec);

  const protoExplicit = hasTcp || hasUdp || hasIcmp;
  if (protoExplicit) {
    const protoOk =
      (pktProto === 'TCP' && hasTcp) ||
      (pktProto === 'UDP' && hasUdp) ||
      (pktProto === 'ICMP' && hasIcmp);
    if (!protoOk) {
      return {
        matched: false,
        reason: `Protocol ${pktProto} ∉ rule spec (${ruleProtoSpec})`,
      };
    }
  }

  if (pktProto === 'ICMP') {
    return { matched: true, reason: 'Protocol ICMP matched' };
  }

  // Extract explicit ports & ranges from spec (skip version numbers like TLS 1.3 or ML-KEM-768)
  const sanitized = spec
    .replace(/TLS\s*1\.\d/g, '')
    .replace(/ML-KEM-\d+/g, '')
    .replace(/ML-DSA-\d+/g, '')
    .replace(/IEC-\d+/g, '')
    .replace(/FC\s*\d+/g, '')
    .replace(/802\.1X/g, '');

  const rangeMatches = [...sanitized.matchAll(/\b(\d{1,5})\s*-\s*(\d{1,5})\b/g)];
  const ranges: Array<[number, number]> = rangeMatches.map((m) => [Number(m[1]), Number(m[2])]);

  // Remove ranges before finding single ports
  const withoutRanges = sanitized.replace(/\b\d{1,5}\s*-\s*\d{1,5}\b/g, '');
  const singlePorts = [...withoutRanges.matchAll(/\b(\d{1,5})\b/g)]
    .map((m) => Number(m[1]))
    .filter((p) => p >= 1 && p <= 65535);

  // Add well-known implied ports if named without numeric list
  if (singlePorts.length === 0 && ranges.length === 0) {
    if (spec.includes('HTTPS') || spec.includes('TLS')) singlePorts.push(443, 8443);
    if (spec.includes('QUIC')) singlePorts.push(443);
    if (spec.includes('SSH')) singlePorts.push(22);
    if (spec.includes('SMB')) singlePorts.push(445);
    if (spec.includes('RDP')) singlePorts.push(3389);
    if (spec.includes('MODBUS')) singlePorts.push(502);
    if (spec.includes('OPC-UA')) singlePorts.push(4840);
    if (spec.includes('DNS')) singlePorts.push(53);
    if (spec.includes('WIREGUARD')) singlePorts.push(51820);
  }

  if (singlePorts.length === 0 && ranges.length === 0) {
    return { matched: true, reason: `Protocol ${pktProto} matched (port wildcard)` };
  }

  const inSingle = singlePorts.includes(pktDstPort);
  const inRange = ranges.some(([lo, hi]) => pktDstPort >= lo && pktDstPort <= hi);

  if (inSingle || inRange) {
    return { matched: true, reason: `${pktProto}/${pktDstPort} ∈ rule port set` };
  }

  return {
    matched: false,
    reason: `Dst port ${pktDstPort} ∉ {${[
      ...singlePorts,
      ...ranges.map(([a, b]) => `${a}-${b}`),
    ].join(', ')}}`,
  };
}

function classifyActionVerdict(action: string): {
  verdict: DryRunSimulationResult['verdict'];
  label: string;
} {
  const upper = action.toUpperCase();
  if (upper.includes('ALLOW') || upper.includes('PQC_ENCLAVE')) {
    return { verdict: 'ALLOW', label: 'ALLOW · BROKERED / ATTESTED PASS' };
  }
  if (upper.includes('DROP_WRITE')) {
    return { verdict: 'DROP_OPCODE', label: 'DROP · ICS WRITE OPCODE BLOCKED' };
  }
  if (upper.includes('QUARANTINE') || upper.includes('ISOLATE')) {
    return { verdict: 'QUARANTINE', label: 'QUARANTINE · AUTO-BLACKLIST & DROP' };
  }
  if (upper.includes('RATE_LIMIT')) {
    return { verdict: 'RATE_LIMIT', label: 'RATE-LIMIT · SYN/FLOOD THROTTLED' };
  }
  return { verdict: 'DENY', label: 'DROP / DENY · ZERO TRUST BLOCKED' };
}

export function evaluatePacketAgainstRules(
  packet: SamplePacketPayload,
  rules: DryRunEvaluableRule[]
): DryRunSimulationResult {
  const steps: RuleEvalStep[] = [];
  const auditRuleIds: string[] = [];
  let matchedRule: DryRunEvaluableRule | null = null;
  let totalMicros = 0;

  for (let i = 0; i < rules.length; i += 1) {
    const rule = rules[i];
    const stepMicros = 2 + ((i * 3 + packet.dstPort) % 5);
    totalMicros += stepMicros;

    if (rule.status === 'DISABLED') {
      steps.push({
        ruleId: rule.id,
        ruleName: rule.name,
        action: rule.action,
        status: rule.status,
        outcome: 'SKIPPED_DISABLED',
        reason: 'Policy disabled — bypassed in kernel table',
        evalMicros: 1,
      });
      continue;
    }

    const srcOk = ipMatchesCidr(packet.srcIp, rule.sourceSubnet);
    if (!srcOk) {
      steps.push({
        ruleId: rule.id,
        ruleName: rule.name,
        action: rule.action,
        status: rule.status,
        outcome: 'NO_MATCH',
        reason: `Src ${packet.srcIp} ∉ ${rule.sourceSubnet}`,
        evalMicros: stepMicros,
      });
      continue;
    }

    const dstOk = ipMatchesCidr(packet.dstIp, rule.destSubnet);
    if (!dstOk) {
      steps.push({
        ruleId: rule.id,
        ruleName: rule.name,
        action: rule.action,
        status: rule.status,
        outcome: 'NO_MATCH',
        reason: `Dst ${packet.dstIp} ∉ ${rule.destSubnet}`,
        evalMicros: stepMicros,
      });
      continue;
    }

    const protoCheck = protocolAndPortMatches(
      packet.protocol,
      packet.dstPort,
      rule.protocolPorts
    );
    if (!protoCheck.matched) {
      steps.push({
        ruleId: rule.id,
        ruleName: rule.name,
        action: rule.action,
        status: rule.status,
        outcome: 'NO_MATCH',
        reason: protoCheck.reason,
        evalMicros: stepMicros,
      });
      continue;
    }

    // Identity / mTLS attestation check for ALLOW rules requiring SPIFFE/TPM
    const isAllowRule =
      rule.action.toUpperCase().includes('ALLOW') ||
      rule.action.toUpperCase().includes('PQC_ENCLAVE');
    if (
      isAllowRule &&
      rule.identityRequirement?.toUpperCase().includes('SPIFFE') &&
      packet.identity !== 'SPIFFE_MTLS_TPM'
    ) {
      steps.push({
        ruleId: rule.id,
        ruleName: rule.name,
        action: rule.action,
        status: rule.status,
        outcome: 'NO_MATCH',
        reason: `Identity posture ${packet.identity} lacks required SPIFFE SVID + TPM 2.0`,
        evalMicros: stepMicros,
      });
      continue;
    }

    if (rule.status === 'AUDIT_ONLY') {
      auditRuleIds.push(rule.id);
      steps.push({
        ruleId: rule.id,
        ruleName: rule.name,
        action: rule.action,
        status: rule.status,
        outcome: 'AUDIT_HIT',
        reason: `${protoCheck.reason} · Logged in AUDIT_ONLY (continues evaluation)`,
        evalMicros: stepMicros,
      });
      continue;
    }

    matchedRule = rule;
    steps.push({
      ruleId: rule.id,
      ruleName: rule.name,
      action: rule.action,
      status: rule.status,
      outcome: 'MATCHED_TERMINAL',
      reason: `Matched ${rule.sourceSubnet} → ${rule.destSubnet} (${protoCheck.reason})`,
      evalMicros: stepMicros,
    });
    break;
  }

  const runId = `DRY-${Math.random().toString(16).slice(2, 8).toUpperCase()}`;
  const evaluatedAtUtc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

  if (matchedRule) {
    const { verdict, label } = classifyActionVerdict(matchedRule.action);
    return {
      runId,
      evaluatedAtUtc,
      verdict,
      verdictLabel: label,
      matchedRuleId: matchedRule.id,
      matchedRuleName: matchedRule.name,
      auditRuleIds,
      totalMicros,
      steps,
      packet,
    };
  }

  return {
    runId,
    evaluatedAtUtc,
    verdict: 'IMPLICIT_DENY',
    verdictLabel: 'IMPLICIT DEFAULT-DENY · KERNEL DROP',
    matchedRuleId: null,
    matchedRuleName: null,
    auditRuleIds,
    totalMicros: totalMicros + 2,
    steps,
    packet,
  };
}

export function synthesizeSamplePacketForRule(rule: DryRunEvaluableRule): SamplePacketPayload {
  const sampleIpFromCidr = (cidr: string, fallback: string, hostOffset: number): string => {
    const clean = cidr.trim().toLowerCase();
    if (!clean || clean === 'any' || clean === '0.0.0.0/0' || clean === '*') return fallback;
    const [base, prefixStr] = clean.split('/');
    const octets = base.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => !Number.isFinite(n))) return fallback;
    const prefix = prefixStr !== undefined ? Number(prefixStr) : 32;
    if (prefix >= 32) return octets.join('.');
    const last = Math.min(254, Math.max(1, (octets[3] || 0) + hostOffset));
    return `${octets[0]}.${octets[1]}.${octets[2]}.${last}`;
  };

  const upperSpec = rule.protocolPorts.toUpperCase();
  const protocol: DryRunProtocol =
    /\bUDP\b|\bQUIC\b|\bWIREGUARD\b|\bDNS\b/.test(upperSpec) && !/\bTCP\b/.test(upperSpec)
      ? 'UDP'
      : /\bICMP\b/.test(upperSpec) && !/\bTCP\b|\bUDP\b/.test(upperSpec)
        ? 'ICMP'
        : 'TCP';

  const cleanedSpec = upperSpec
    .replace(/TLS\s*1\.\d/g, '')
    .replace(/ML-KEM-\d+/g, '')
    .replace(/ML-DSA-\d+/g, '')
    .replace(/IEC-\d+/g, '')
    .replace(/802\.1X/g, '');
  const portMatch = /\b(\d{1,5})\b/.exec(cleanedSpec);
  const dstPort = portMatch
    ? Math.max(1, Math.min(65535, Number(portMatch[1])))
    : protocol === 'UDP'
      ? 51820
      : 443;

  const isAllowSpiffe =
    (rule.action.toUpperCase().includes('ALLOW') || rule.action.toUpperCase().includes('PQC')) &&
    Boolean(rule.identityRequirement?.toUpperCase().includes('SPIFFE'));

  return {
    id: `rule-probe-${rule.id}`,
    label: `Targeted Probe (${rule.id})`,
    tag: `${protocol} ${dstPort}`,
    srcIp: sampleIpFromCidr(rule.sourceSubnet, '10.42.10.44', 14),
    srcPort: 52410,
    dstIp: sampleIpFromCidr(rule.destSubnet, '172.20.40.18', 7),
    dstPort,
    protocol,
    identity: isAllowSpiffe ? 'SPIFFE_MTLS_TPM' : 'UNATTESTED',
    payloadSummary: `Targeted pre-flight probe synthesized for ${rule.id} (${rule.protocolPorts})`,
    payloadHex: '45 00 00 40 7a 1c 40 00 40 06 a2 19 0a 2a 0a 0e ac 14 28 07',
  };
}

interface FirewallDryRunSimulatorProps {
  activeFw: FirewallNode;
  rules: DryRunEvaluableRule[];
  targetedRule?: DryRunEvaluableRule | null;
  targetedRuleTick?: number;
  onClose: () => void;
  onMatchedRuleChange?: (ruleId: string | null) => void;
  onEmitCliOutput?: (output: string) => void;
  onReadyToCommit?: () => void;
  commitButtonLabel?: string;
}

export const FirewallDryRunSimulator: React.FC<FirewallDryRunSimulatorProps> = ({
  activeFw,
  rules,
  targetedRule,
  targetedRuleTick = 0,
  onClose,
  onMatchedRuleChange,
  onEmitCliOutput,
  onReadyToCommit,
  commitButtonLabel = 'Commit Validated Policy',
}) => {
  const [selectedPresetId, setSelectedPresetId] = useState<string>(SAMPLE_PACKET_PAYLOADS[0].id);
  const [srcIp, setSrcIp] = useState(SAMPLE_PACKET_PAYLOADS[0].srcIp);
  const [dstIp, setDstIp] = useState(SAMPLE_PACKET_PAYLOADS[0].dstIp);
  const [protocol, setProtocol] = useState<DryRunProtocol>(SAMPLE_PACKET_PAYLOADS[0].protocol);
  const [dstPort, setDstPort] = useState(String(SAMPLE_PACKET_PAYLOADS[0].dstPort));
  const [identity, setIdentity] = useState<DryRunIdentityPosture>(
    SAMPLE_PACKET_PAYLOADS[0].identity
  );
  const [payloadSummary, setPayloadSummary] = useState(SAMPLE_PACKET_PAYLOADS[0].payloadSummary);
  const [payloadHex, setPayloadHex] = useState(SAMPLE_PACKET_PAYLOADS[0].payloadHex);

  const [isEvaluating, setIsEvaluating] = useState(false);
  const [result, setResult] = useState<DryRunSimulationResult | null>(null);
  const [batchResults, setBatchResults] = useState<DryRunSimulationResult[] | null>(null);
  const [copiedTrace, setCopiedTrace] = useState(false);

  const currentPacket = useMemo<SamplePacketPayload>(
    () => ({
      id: selectedPresetId,
      label:
        SAMPLE_PACKET_PAYLOADS.find((p) => p.id === selectedPresetId)?.label ??
        'Custom Packet Payload',
      tag: `${protocol} ${dstPort}`,
      srcIp: srcIp.trim() || '10.42.10.44',
      srcPort: 51822,
      dstIp: dstIp.trim() || '172.20.40.18',
      dstPort: Math.max(0, Math.min(65535, Number(dstPort) || 0)),
      protocol,
      identity,
      payloadSummary,
      payloadHex,
    }),
    [selectedPresetId, srcIp, dstIp, protocol, dstPort, identity, payloadSummary, payloadHex]
  );

  const runSimulation = (packetToTest: SamplePacketPayload) => {
    setIsEvaluating(true);
    window.setTimeout(() => {
      const evalResult = evaluatePacketAgainstRules(packetToTest, rules);
      setResult(evalResult);
      setIsEvaluating(false);
      onMatchedRuleChange?.(evalResult.matchedRuleId);

      if (onEmitCliOutput) {
        const traceLines = [
          `[PRE-FLIGHT DRY-RUN SIMULATION · ${evalResult.runId} · ${evalResult.evaluatedAtUtc}]`,
          `Node: ${activeFw.name} (${activeFw.ip} · ${activeFw.type}) · Mode: NON-DESTRUCTIVE DRY-RUN (0 prod mutations)`,
          `Packet: ${packetToTest.protocol} ${packetToTest.srcIp}:${packetToTest.srcPort} -> ${packetToTest.dstIp}:${packetToTest.dstPort} · Identity=${packetToTest.identity}`,
          `Payload: ${packetToTest.payloadSummary}`,
          `Verdict: ${evalResult.verdictLabel} (${evalResult.totalMicros} µs)${
            evalResult.matchedRuleId ? ` · Matched Rule: ${evalResult.matchedRuleId}` : ' · Implicit Default-Deny'
          }`,
          `--- Evaluation Trace (${evalResult.steps.length} rules inspected) ---`,
          ...evalResult.steps.map(
            (s, idx) =>
              `  [${idx + 1}] ${s.ruleId} (${s.status}) -> ${s.outcome}: ${s.reason} (${s.evalMicros} µs)`
          ),
        ];
        onEmitCliOutput(traceLines.join('\n'));
      }
    }, 240);
  };

  // Run an initial dry-run immediately when opened (or when a specific rule row is targeted)
  useEffect(() => {
    const seedPacket = targetedRule
      ? synthesizeSamplePacketForRule(targetedRule)
      : SAMPLE_PACKET_PAYLOADS[0];
    setSelectedPresetId(seedPacket.id);
    setSrcIp(seedPacket.srcIp);
    setDstIp(seedPacket.dstIp);
    setProtocol(seedPacket.protocol);
    setDstPort(String(seedPacket.dstPort));
    setIdentity(seedPacket.identity);
    setPayloadSummary(seedPacket.payloadSummary);
    setPayloadHex(seedPacket.payloadHex);
    const initial = evaluatePacketAgainstRules(seedPacket, rules);
    setResult(initial);
    setBatchResults(null);
    onMatchedRuleChange?.(initial.matchedRuleId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetedRule?.id, targetedRuleTick]);

  useEffect(() => {
    return () => {
      onMatchedRuleChange?.(null);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleRunBatchValidation = () => {
    setIsEvaluating(true);
    window.setTimeout(() => {
      const suite = SAMPLE_PACKET_PAYLOADS.map((pkt) => evaluatePacketAgainstRules(pkt, rules));
      setBatchResults(suite);
      if (suite[0]) {
        setResult(suite[0]);
        onMatchedRuleChange?.(suite[0].matchedRuleId);
      }
      setIsEvaluating(false);
      if (onEmitCliOutput) {
        const lines = [
          `[PRE-FLIGHT BATCH DRY-RUN SUITE · ${activeFw.name} · ${suite.length}/${suite.length} PAYLOADS EVALUATED]`,
          ...suite.map(
            (r, idx) =>
              `  [${idx + 1}] ${r.packet.label} (${r.packet.protocol} ${r.packet.srcIp} -> ${r.packet.dstIp}:${r.packet.dstPort}) => ${r.verdict} (${r.matchedRuleId ?? 'IMPLICIT-DENY'} · ${r.totalMicros} µs)`
          ),
        ];
        onEmitCliOutput(lines.join('\n'));
      }
    }, 260);
  };

  const handleSelectPreset = (preset: SamplePacketPayload) => {
    setSelectedPresetId(preset.id);
    setSrcIp(preset.srcIp);
    setDstIp(preset.dstIp);
    setProtocol(preset.protocol);
    setDstPort(String(preset.dstPort));
    setIdentity(preset.identity);
    setPayloadSummary(preset.payloadSummary);
    setPayloadHex(preset.payloadHex);
    runSimulation(preset);
  };

  const handleCopyTrace = () => {
    if (!result) return;
    const summary = JSON.stringify(
      {
        runId: result.runId,
        mode: 'PRE_FLIGHT_DRY_RUN',
        node: activeFw.name,
        engine: activeFw.type,
        evaluatedAtUtc: result.evaluatedAtUtc,
        verdict: result.verdict,
        matchedRuleId: result.matchedRuleId,
        auditRuleIds: result.auditRuleIds,
        latencyMicros: result.totalMicros,
        packet: result.packet,
        steps: result.steps,
      },
      null,
      2
    );
    navigator.clipboard?.writeText(summary).catch(() => {});
    setCopiedTrace(true);
    window.setTimeout(() => setCopiedTrace(false), 1800);
  };

  const verdictTone =
    result?.verdict === 'ALLOW'
      ? {
          box: 'bg-emerald-950/55 border-emerald-500/60 text-emerald-100',
          badge: 'bg-emerald-500/20 border-emerald-400/60 text-emerald-200',
          icon: <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />,
        }
      : result?.verdict === 'DROP_OPCODE' || result?.verdict === 'RATE_LIMIT'
        ? {
            box: 'bg-amber-950/55 border-amber-500/60 text-amber-100',
            badge: 'bg-amber-500/20 border-amber-400/60 text-amber-200',
            icon: <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />,
          }
        : {
            box: 'bg-rose-950/55 border-rose-500/60 text-rose-100',
            badge: 'bg-rose-500/20 border-rose-400/60 text-rose-200',
            icon: <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />,
          };

  return (
    <div
      role="region"
      aria-label="Pre-Flight Dry-Run Policy Simulation Engine"
      className="relative overflow-hidden rounded-xl bg-slate-950/95 border border-cyan-500/45 p-4 space-y-3.5 shadow-lg"
    >
      {/* Animated scan beam while evaluating */}
      {isEvaluating && (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-0 top-0 h-0.5 overflow-hidden bg-cyan-950"
        >
          <div className="fw-dryrun-scan-beam w-2/5 h-full bg-gradient-to-r from-transparent via-cyan-300 to-transparent" />
        </div>
      )}

      {/* Simulator Header */}
      <div className="flex flex-wrap items-start justify-between gap-2 pb-2.5 border-b border-slate-800/90">
        <div className="space-y-0.5 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <FlaskConical className="w-4 h-4 text-cyan-400 shrink-0" />
            <h4 className="text-xs font-bold uppercase tracking-wider text-cyan-200">
              Pre-Flight Dry-Run Policy Simulator
            </h4>
            <span className="px-1.5 py-0.5 rounded bg-cyan-950/80 border border-cyan-600/60 text-[10px] font-mono font-bold text-cyan-300">
              SANDBOX · ZERO PROD IMPACT
            </span>
          </div>
          <p className="text-[11px] text-slate-400">
            Evaluate candidate packet payloads against all{' '}
            <span className="font-mono text-slate-200 tabular-nums">{rules.length}</span> active
            policy rules on <span className="font-mono text-slate-200">{activeFw.name}</span>{' '}
            before production commit.
          </p>
        </div>

        <button
          type="button"
          onClick={onClose}
          aria-label="Close Pre-Flight Dry-Run Simulator"
          className="p-1 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800/80 transition-colors cursor-pointer"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Sample Packet Payload Presets */}
      <div className="space-y-1.5">
        <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
          <Sparkles className="w-3 h-3 text-cyan-400" />
          <span>Sample Packet Payloads (1-Click Test Vectors)</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-1.5">
          {SAMPLE_PACKET_PAYLOADS.map((preset) => {
            const active = selectedPresetId === preset.id;
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => handleSelectPreset(preset)}
                className={`text-left px-2.5 py-2 rounded-lg border transition-all cursor-pointer ${
                  active
                    ? 'bg-cyan-950/60 border-cyan-400/80 text-cyan-100 shadow-sm'
                    : 'bg-slate-900/85 border-slate-800 hover:border-slate-600 text-slate-300 hover:text-slate-100'
                }`}
              >
                <div className="text-[11px] font-semibold leading-tight truncate">
                  {preset.label}
                </div>
                <div className="text-[10px] font-mono text-slate-400 mt-0.5 tabular-nums truncate">
                  {preset.tag}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Packet Tuple & L7 Payload Controls */}
      <div className="grid grid-cols-2 sm:grid-cols-6 gap-2 text-xs font-mono">
        <label className="sm:col-span-2 space-y-1">
          <span className="text-[10px] uppercase text-slate-400">Source IP</span>
          <input
            type="text"
            value={srcIp}
            onChange={(e) => setSrcIp(e.target.value)}
            className="w-full bg-slate-900 border border-slate-700/90 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 tabular-nums focus:outline-none focus:border-cyan-400"
          />
        </label>
        <label className="sm:col-span-2 space-y-1">
          <span className="text-[10px] uppercase text-slate-400">Destination IP</span>
          <input
            type="text"
            value={dstIp}
            onChange={(e) => setDstIp(e.target.value)}
            className="w-full bg-slate-900 border border-slate-700/90 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 tabular-nums focus:outline-none focus:border-cyan-400"
          />
        </label>
        <label className="space-y-1">
          <span className="text-[10px] uppercase text-slate-400">Proto</span>
          <select
            value={protocol}
            onChange={(e) => setProtocol(e.target.value as DryRunProtocol)}
            className="w-full bg-slate-900 border border-slate-700/90 rounded-lg px-2 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-400 cursor-pointer"
          >
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
          </select>
        </label>
        <label className="space-y-1">
          <span className="text-[10px] uppercase text-slate-400">Dst Port</span>
          <input
            type="number"
            min={0}
            max={65535}
            value={dstPort}
            onChange={(e) => setDstPort(e.target.value)}
            className="w-full bg-slate-900 border border-slate-700/90 rounded-lg px-2 py-1.5 text-xs text-slate-100 tabular-nums focus:outline-none focus:border-cyan-400"
          />
        </label>

        <label className="col-span-2 sm:col-span-3 space-y-1">
          <span className="text-[10px] uppercase text-slate-400">Identity / mTLS Posture</span>
          <select
            value={identity}
            onChange={(e) => setIdentity(e.target.value as DryRunIdentityPosture)}
            className="w-full bg-slate-900 border border-slate-700/90 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-400 cursor-pointer"
          >
            <option value="UNATTESTED">Unattested / Raw Socket</option>
            <option value="SPIFFE_MTLS_TPM">SPIFFE SVID + TPM 2.0 mTLS</option>
            <option value="EAP_TLS_8021X">802.1X EAP-TLS Device Posture</option>
            <option value="PAM_FOUR_EYES">Four-Eyes PAM Safety Interlock</option>
          </select>
        </label>

        <div className="col-span-2 sm:col-span-3 flex items-end justify-end gap-2 flex-wrap">
          <button
            type="button"
            onClick={handleRunBatchValidation}
            disabled={isEvaluating}
            className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 disabled:opacity-60 border border-cyan-700/70 hover:border-cyan-400/80 text-cyan-200 font-semibold text-xs inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
            title="Run all 5 sample attack & valid mTLS packet payloads as a pre-commit verification suite"
          >
            <ListChecks className="w-3.5 h-3.5 text-cyan-400" />
            <span>Batch Suite (5)</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setBatchResults(null);
              runSimulation(currentPacket);
            }}
            disabled={isEvaluating}
            className="px-3.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 text-slate-950 font-bold text-xs inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            <span>{isEvaluating ? 'Evaluating Rules…' : 'Run Dry-Run Simulation'}</span>
          </button>
        </div>
      </div>

      {/* Optional 5-Payload Batch Pre-Flight Matrix */}
      {batchResults && (
        <div className="rounded-xl bg-slate-900/95 border border-cyan-500/40 p-3 space-y-2">
          <div className="flex items-center justify-between gap-2 text-[10.5px] font-mono">
            <span className="text-cyan-200 font-bold uppercase tracking-wider inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
              Pre-Flight Suite Matrix ({batchResults.length}/{batchResults.length} Verified · 0 Kernel Errors)
            </span>
            <button
              type="button"
              onClick={() => setBatchResults(null)}
              className="text-slate-400 hover:text-slate-200 underline cursor-pointer"
            >
              Dismiss Suite
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-1.5 font-mono text-[10px]">
            {batchResults.map((br) => (
              <button
                key={br.runId}
                type="button"
                onClick={() => {
                  setResult(br);
                  onMatchedRuleChange?.(br.matchedRuleId);
                }}
                className={`text-left p-2 rounded-lg border transition-all cursor-pointer ${
                  result?.runId === br.runId
                    ? 'bg-cyan-950/60 border-cyan-400/80'
                    : 'bg-slate-950/85 border-slate-800 hover:border-slate-600'
                }`}
              >
                <div className="text-slate-100 font-semibold truncate">{br.packet.label}</div>
                <div className="flex items-center justify-between gap-1 mt-1">
                  <span
                    className={`font-bold ${
                      br.verdict === 'ALLOW'
                        ? 'text-emerald-300'
                        : br.verdict === 'DROP_OPCODE'
                          ? 'text-amber-300'
                          : 'text-rose-300'
                    }`}
                  >
                    {br.verdict}
                  </span>
                  <span className="text-cyan-300 tabular-nums">
                    {br.matchedRuleId ?? 'DEFAULT'}
                  </span>
                </div>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Packet Hex Frame Preview */}
      <div className="rounded-lg bg-black/75 border border-slate-800/90 px-3 py-2 font-mono text-[10.5px] flex flex-col sm:flex-row sm:items-center justify-between gap-1.5">
        <div className="text-slate-300 truncate">
          <span className="text-slate-500 uppercase mr-1.5">L7 Payload:</span>
          <span>{payloadSummary}</span>
        </div>
        <div className="text-cyan-400/90 tabular-nums shrink-0 truncate max-w-full sm:max-w-[42%]">
          0x: {payloadHex}
        </div>
      </div>

      {/* Simulation Verdict & Step-by-Step Evaluation Trace */}
      {result && (
        <div className="space-y-2.5">
          <div
            className={`rounded-xl border px-3.5 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${verdictTone.box}`}
          >
            <div className="flex items-start gap-2.5 min-w-0">
              {verdictTone.icon}
              <div className="space-y-0.5 min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-xs font-mono font-bold tracking-wide">
                    {result.verdictLabel}
                  </span>
                  <span
                    className={`px-1.5 py-0.5 rounded border text-[10px] font-mono font-bold tabular-nums ${verdictTone.badge}`}
                  >
                    {result.matchedRuleId
                      ? `RULE ${result.matchedRuleId}`
                      : 'IMPLICIT DEFAULT-DENY'}
                  </span>
                  <span className="text-[10px] font-mono text-slate-300/90 tabular-nums">
                    {result.totalMicros} µs · {result.steps.length} rules checked · {result.runId}
                  </span>
                </div>
                <div className="text-[11px] text-slate-200/90 leading-snug">
                  {result.matchedRuleName
                    ? `Matched policy "${result.matchedRuleName}" — row highlighted in active policy table below.`
                    : 'No explicit enforcing rule matched this packet; kernel default-deny policy drops the frame.'}
                </div>
                {result.auditRuleIds.length > 0 && (
                  <div className="text-[10.5px] font-mono text-amber-200">
                    Audit-Only hits logged before terminal verdict: {result.auditRuleIds.join(', ')}
                  </div>
                )}
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0 flex-wrap">
              <button
                type="button"
                onClick={handleCopyTrace}
                className="px-2.5 py-1 rounded-lg bg-slate-950/80 hover:bg-slate-900 border border-slate-700 text-[11px] font-mono text-slate-200 inline-flex items-center gap-1 cursor-pointer transition-colors"
              >
                {copiedTrace ? (
                  <Check className="w-3 h-3 text-emerald-400" />
                ) : (
                  <Copy className="w-3 h-3 text-cyan-400" />
                )}
                <span>{copiedTrace ? 'Copied Trace' : 'Copy JSON Trace'}</span>
              </button>
              {onReadyToCommit && (
                <button
                  type="button"
                  onClick={onReadyToCommit}
                  className="px-2.5 py-1 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-400/70 text-[11px] font-mono font-bold text-emerald-100 inline-flex items-center gap-1 cursor-pointer transition-colors"
                >
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-300" />
                  <span>{commitButtonLabel}</span>
                </button>
              )}
            </div>
          </div>

          {/* Step-by-step Rule Evaluation Chain */}
          <div className="rounded-lg bg-slate-900/90 border border-slate-800 p-2.5 space-y-1.5">
            <div className="flex items-center justify-between text-[10px] font-mono uppercase tracking-wider text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <Terminal className="w-3 h-3 text-cyan-400" />
                Kernel Rule Evaluation Chain ({activeFw.type.replace(/_/g, ' ')})
              </span>
              <span className="tabular-nums">
                Evaluated {result.steps.length}/{rules.length} rules
              </span>
            </div>
            <div className="max-h-36 overflow-y-auto divide-y divide-slate-800/70 font-mono text-[10.5px]">
              {result.steps.map((step, idx) => (
                <div
                  key={`${result.runId}-${step.ruleId}-${idx}`}
                  className={`py-1.5 px-2 flex flex-wrap items-center justify-between gap-2 ${
                    step.outcome === 'MATCHED_TERMINAL'
                      ? 'bg-cyan-950/55 text-cyan-100 rounded'
                      : step.outcome === 'AUDIT_HIT'
                        ? 'bg-amber-950/35 text-amber-200 rounded'
                        : 'text-slate-400'
                  }`}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-slate-500 tabular-nums w-4">#{idx + 1}</span>
                    <span
                      className={`font-bold whitespace-nowrap ${
                        step.outcome === 'MATCHED_TERMINAL'
                          ? 'text-cyan-300'
                          : step.outcome === 'AUDIT_HIT'
                            ? 'text-amber-300'
                            : 'text-slate-300'
                      }`}
                    >
                      {step.ruleId}
                    </span>
                    <span className="truncate">{step.reason}</span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0 tabular-nums">
                    <span
                      className={`px-1.5 py-0.5 rounded text-[9.5px] font-bold uppercase ${
                        step.outcome === 'MATCHED_TERMINAL'
                          ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/50'
                          : step.outcome === 'AUDIT_HIT'
                            ? 'bg-amber-500/20 text-amber-200 border border-amber-500/50'
                            : step.outcome === 'SKIPPED_DISABLED'
                              ? 'bg-slate-800 text-slate-500'
                              : 'bg-slate-950 text-slate-400'
                      }`}
                    >
                      {step.outcome === 'MATCHED_TERMINAL'
                        ? 'MATCHED'
                        : step.outcome === 'AUDIT_HIT'
                          ? 'AUDIT HIT'
                          : step.outcome === 'SKIPPED_DISABLED'
                            ? 'DISABLED'
                            : 'NEXT'}
                    </span>
                    <span className="text-[10px] text-slate-500 w-9 text-right">
                      {step.evalMicros} µs
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
