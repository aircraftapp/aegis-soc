import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Flame,
  RotateCcw,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Terminal,
  X,
} from 'lucide-react';
import { EdrSensor, FirewallNode, TelemetryEvent } from '../types/security';
import { ArtexControlId } from '../utils/artexDefenseFramework';

interface ArtexGapAnalysisOverlayD3Props {
  isOpen: boolean;
  onClose: () => void;
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents?: TelemetryEvent[];
  unmitigatedRpkiCount?: number;
  initialPrimitiveId?: ArtexControlId | null;
  initialDrawerOpen?: boolean;
}

interface ArtexPrimitiveSpec {
  id: ArtexControlId;
  shortLabel: string;
  fullName: string;
  requiredPct: number;
}

const ARTEX_PRIMITIVE_SPECS: ArtexPrimitiveSpec[] = [
  { id: 'ARTEX-DC-01', shortLabel: 'Boundary', fullName: 'Boundary Defense', requiredPct: 95 },
  { id: 'ARTEX-DC-02', shortLabel: 'Runtime', fullName: 'Runtime Containment', requiredPct: 96 },
  { id: 'ARTEX-DC-03', shortLabel: 'Segment', fullName: 'Internal Segmentation', requiredPct: 94 },
  { id: 'ARTEX-DC-04', shortLabel: 'Crypto/HSM', fullName: 'Cryptographic Custody', requiredPct: 96 },
  { id: 'ARTEX-DC-05', shortLabel: 'Identity', fullName: 'Identity & ZTNA', requiredPct: 92 },
  { id: 'ARTEX-DC-06', shortLabel: 'Routing', fullName: 'Routing Integrity', requiredPct: 95 },
];

interface NodePrimitiveCell {
  primitiveId: ArtexControlId;
  primitiveName: string;
  actualPct: number;
  requiredPct: number;
  deltaPct: number;
}

interface AuditedFleetNode {
  id: string;
  name: string;
  kind: 'Firewall' | 'EDR Sensor';
  ip: string;
  platformDetail: string;
  policySummary: string;
  statusLabel: string;
  cells: NodePrimitiveCell[];
  avgDeltaPct: number;
  deficitCount: number;
  isIncomplete: boolean;
  missingControls: string[];
  recommendedPatchCmd: string;
  activeAlertsOnNode: number;
}

interface DrilldownAuditItem {
  id: string;
  category: 'Firewall Rule' | 'EDR Policy' | 'System Setting';
  targetAsset: string;
  controlKey: string;
  currentState: string;
  requiredState: string;
  deltaGainPct: number;
  fixCommand: string;
}

type NodeScopeFilter = 'all' | 'firewalls' | 'edr' | 'incomplete';

function evaluateFleetNodes(params: {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents: TelemetryEvent[];
  unmitigatedRpkiCount: number;
  patchedNodeIds: string[];
  remediatedPrimitiveIds: ArtexControlId[];
}): AuditedFleetNode[] {
  const {
    firewalls,
    edrSensors,
    telemetryEvents,
    unmitigatedRpkiCount,
    patchedNodeIds,
    remediatedPrimitiveIds,
  } = params;
  const clamp = (v: number) => Math.max(52, Math.min(100, Math.round(v)));

  const fwResults: AuditedFleetNode[] = firewalls.map((fw, idx) => {
    const isNodePatched = patchedNodeIds.includes(fw.id);
    const isPrimFixed = (p: ArtexControlId) => isNodePatched || remediatedPrimitiveIds.includes(p);

    const cfg = (fw.configPreview || '').toLowerCase();
    const tableNames = fw.activeDynamicTables.map((t) => t.tableName.toLowerCase()).join(' ');
    const activeAlertsOnNode = telemetryEvents.filter(
      (e) =>
        (e.severity === 'critical' || e.severity === 'high') &&
        (e.device.toLowerCase().includes(fw.name.toLowerCase()) ||
          e.srcIp === fw.ip ||
          e.dstIp === fw.ip)
    ).length;

    const hasBurstTable =
      cfg.includes('overload') ||
      cfg.includes('limit rate') ||
      cfg.includes('pipe') ||
      tableNames.includes('bruteforce') ||
      tableNames.includes('violators') ||
      tableNames.includes('ratethrottled');

    const hasDynamicDrop =
      tableNames.includes('blacklist') ||
      tableNames.includes('c2_drop') ||
      tableNames.includes('dag') ||
      tableNames.includes('stix') ||
      tableNames.includes('blackhole');

    const hasRpkiGuard = cfg.includes('rpki') || cfg.includes('route-map');
    const hasCryptoInspect =
      cfg.includes('strict-threat-inspection') ||
      cfg.includes('tls') ||
      fw.type === 'palo_alto' ||
      fw.type === 'linux_nftables';
    const isEnforcing = fw.status === 'enforcing';

    const missingControls: string[] = [];

    const dc01Actual = isPrimFixed('ARTEX-DC-01')
      ? 98
      : clamp(
          (isEnforcing ? 92 : 74) + (hasBurstTable ? 5 : -9) - Math.min(6, activeAlertsOnNode * 2)
        );
    if (!isPrimFixed('ARTEX-DC-01') && dc01Actual < 95) {
      missingControls.push(
        hasBurstTable
          ? 'Perimeter rate-limit threshold lags ARTEX burst ceiling under active telemetry load'
          : 'Missing stateful burst/overload drop table for automated ARTEX scanner sweeps'
      );
    }

    const dc02Actual = isPrimFixed('ARTEX-DC-02')
      ? 97
      : clamp(
          fw.type === 'linux_nftables' || fw.type === 'cilium_tetragon'
            ? 95
            : isEnforcing
            ? 84 + (fw.activeRulesCount > 200 ? 6 : 0)
            : 72
        );
    if (!isPrimFixed('ARTEX-DC-02') && dc02Actual < 96) {
      missingControls.push(
        'Gateway lacks synchronized kernel eBPF/XDP runtime feedback hook from upstream EDR sensors'
      );
    }

    const dc03Actual = isPrimFixed('ARTEX-DC-03')
      ? 96
      : clamp(
          (isEnforcing ? 90 : 75) +
            (hasDynamicDrop ? 6 : -10) -
            (fw.activeDynamicTables.length < 2 ? 4 : 0)
        );
    if (!isPrimFixed('ARTEX-DC-03') && dc03Actual < 94) {
      missingControls.push(
        'Dynamic C2/segmentation block table requires dual-feed STIX/MISP synchronization'
      );
    }

    const dc04Actual = isPrimFixed('ARTEX-DC-04')
      ? 98
      : clamp((hasCryptoInspect ? 92 : 83) + (fw.activeRulesCount >= 250 ? 4 : -2));
    if (!isPrimFixed('ARTEX-DC-04') && dc04Actual < 96) {
      missingControls.push(
        'TLS 1.3 / ML-KEM-1024 inspection profile & VLAN-9 HSM ACL pinning incomplete on transit zone'
      );
    }

    const dc05Actual = isPrimFixed('ARTEX-DC-05')
      ? 95
      : clamp((isEnforcing ? 88 : 74) + (idx % 2 === 0 ? 5 : -4));
    if (!isPrimFixed('ARTEX-DC-05') && dc05Actual < 92) {
      missingControls.push(
        'ZTNA ephemeral peer attestation tag not yet enforced on ingress security policy'
      );
    }

    const dc06Actual = isPrimFixed('ARTEX-DC-06')
      ? 97
      : clamp((hasRpkiGuard ? 96 : 84) - Math.min(8, unmitigatedRpkiCount * 3));
    if (!isPrimFixed('ARTEX-DC-06') && dc06Actual < 95) {
      missingControls.push(
        `Missing strict RPKI-invalid upstream route-map rejection (${unmitigatedRpkiCount} open invalid prefix alerts)`
      );
    }

    const actualMap: Record<ArtexControlId, number> = {
      'ARTEX-DC-01': dc01Actual,
      'ARTEX-DC-02': dc02Actual,
      'ARTEX-DC-03': dc03Actual,
      'ARTEX-DC-04': dc04Actual,
      'ARTEX-DC-05': dc05Actual,
      'ARTEX-DC-06': dc06Actual,
    };

    const cells: NodePrimitiveCell[] = ARTEX_PRIMITIVE_SPECS.map((spec) => {
      const actualPct = actualMap[spec.id];
      const deltaPct = actualPct - spec.requiredPct;
      return {
        primitiveId: spec.id,
        primitiveName: spec.fullName,
        actualPct,
        requiredPct: spec.requiredPct,
        deltaPct,
      };
    });

    const avgDeltaPct = Number(
      (cells.reduce((acc, c) => acc + c.deltaPct, 0) / cells.length).toFixed(1)
    );
    const deficitCount = cells.filter((c) => c.deltaPct < 0).length;

    const patchCmd =
      fw.type === 'openbsd_pf'
        ? `pfctl -f /etc/pf.artex-strict.conf && pfctl -t artex_burst -T replace`
        : fw.type === 'freebsd_ipfw'
        ? `ipfw -q /etc/ipfw.artex-guard.rules && bgpctl reload`
        : fw.type === 'linux_nftables'
        ? `nft -f /etc/nftables.d/artex-primitives.nft && bpftool prog reload`
        : `aegis-ngfw push-artex-bundle --node ${fw.name} --enforce-rpki --sync-dag`;

    return {
      id: fw.id,
      name: fw.name,
      kind: 'Firewall',
      ip: fw.ip,
      platformDetail: fw.osVersion,
      policySummary: `${fw.activeRulesCount} active rules · ${fw.activeDynamicTables.length} dynamic tables`,
      statusLabel: isNodePatched ? 'ARTEX Hardened' : fw.status.toUpperCase(),
      cells,
      avgDeltaPct,
      deficitCount,
      isIncomplete: deficitCount > 0,
      missingControls:
        missingControls.length > 0
          ? missingControls
          : ['All 6 ARTEX firewall control primitives enforced at or above sovereign threshold.'],
      recommendedPatchCmd: patchCmd,
      activeAlertsOnNode,
    };
  });

  const edrResults: AuditedFleetNode[] = edrSensors.map((sensor) => {
    const isNodePatched = patchedNodeIds.includes(sensor.id);
    const isPrimFixed = (p: ArtexControlId) => isNodePatched || remediatedPrimitiveIds.includes(p);

    const pol = sensor.preventionPolicy;
    const enabledPolicyCount = [
      pol.blockMemfdExecution,
      pol.ptraceAntiInjection,
      pol.autoQuarantineOnHighScore,
      pol.ransomwareCanaryShield,
      pol.blockUnsignedBinaries,
    ].filter(Boolean).length;

    const unremediatedFim = sensor.fimEvents.filter(
      (f) => !f.remediated && f.changeType !== 'VERIFIED'
    ).length;

    const activeAlertsOnNode = telemetryEvents.filter(
      (e) =>
        (e.severity === 'critical' || e.severity === 'high') &&
        (e.device.toLowerCase().includes(sensor.hostname.toLowerCase()) ||
          e.srcIp === sensor.ip ||
          e.dstIp === sensor.ip)
    ).length;

    const missingControls: string[] = [];

    const dc01Actual = isPrimFixed('ARTEX-DC-01')
      ? 96
      : clamp(88 + (sensor.status === 'online' ? 6 : -10) - (sensor.anomalyScore > 60 ? 5 : 0));
    if (!isPrimFixed('ARTEX-DC-01') && dc01Actual < 95) {
      missingControls.push(
        `Host ingress rate-telemetry elevated (anomaly score ${sensor.anomalyScore}/100); tighten host socket guard`
      );
    }

    const dc02Actual = isPrimFixed('ARTEX-DC-02')
      ? 98
      : clamp(
          74 +
            (pol.blockMemfdExecution ? 11 : -6) +
            (pol.ptraceAntiInjection ? 11 : -6) -
            Math.min(6, activeAlertsOnNode * 2)
        );
    if (!isPrimFixed('ARTEX-DC-02') && dc02Actual < 96) {
      if (!pol.blockMemfdExecution) {
        missingControls.push('EDR policy gap: blockMemfdExecution is disabled (fileless ELF risk)');
      }
      if (!pol.ptraceAntiInjection) {
        missingControls.push(
          'EDR policy gap: ptraceAntiInjection is disabled (process injection risk)'
        );
      }
      if (pol.blockMemfdExecution && pol.ptraceAntiInjection) {
        missingControls.push(
          'Active runtime anomaly requires kernel LSM audit-to-enforce promotion'
        );
      }
    }

    const dc03Actual = isPrimFixed('ARTEX-DC-03')
      ? 96
      : clamp(
          80 + (pol.autoQuarantineOnHighScore ? 15 : -8) - (sensor.status === 'warning' ? 6 : 0)
        );
    if (!isPrimFixed('ARTEX-DC-03') && dc03Actual < 94) {
      missingControls.push(
        pol.autoQuarantineOnHighScore
          ? 'Host micro-segmentation rule requires automatic cgroup network isolation trigger'
          : 'EDR policy gap: autoQuarantineOnHighScore disabled for lateral containment'
      );
    }

    const dc04Actual = isPrimFixed('ARTEX-DC-04')
      ? 97
      : clamp(82 + (pol.ransomwareCanaryShield ? 14 : -9) - unremediatedFim * 4);
    if (!isPrimFixed('ARTEX-DC-04') && dc04Actual < 96) {
      if (!pol.ransomwareCanaryShield) {
        missingControls.push(
          'EDR policy gap: ransomwareCanaryShield disabled on local cryptographic keystores'
        );
      }
      if (unremediatedFim > 0) {
        missingControls.push(
          `${unremediatedFim} unremediated File Integrity Monitoring (FIM) hash drift alert(s)`
        );
      }
    }

    const dc05Actual = isPrimFixed('ARTEX-DC-05')
      ? 95
      : clamp(78 + (pol.blockUnsignedBinaries ? 15 : -10));
    if (!isPrimFixed('ARTEX-DC-05') && dc05Actual < 92) {
      missingControls.push(
        'EDR policy gap: blockUnsignedBinaries disabled — unsigned binaries allowed to execute'
      );
    }

    const dc06Actual = isPrimFixed('ARTEX-DC-06')
      ? 96
      : clamp(sensor.status === 'online' ? 95 : 85);

    const actualMap: Record<ArtexControlId, number> = {
      'ARTEX-DC-01': dc01Actual,
      'ARTEX-DC-02': dc02Actual,
      'ARTEX-DC-03': dc03Actual,
      'ARTEX-DC-04': dc04Actual,
      'ARTEX-DC-05': dc05Actual,
      'ARTEX-DC-06': dc06Actual,
    };

    const cells: NodePrimitiveCell[] = ARTEX_PRIMITIVE_SPECS.map((spec) => {
      const actualPct = actualMap[spec.id];
      const deltaPct = actualPct - spec.requiredPct;
      return {
        primitiveId: spec.id,
        primitiveName: spec.fullName,
        actualPct,
        requiredPct: spec.requiredPct,
        deltaPct,
      };
    });

    const avgDeltaPct = Number(
      (cells.reduce((acc, c) => acc + c.deltaPct, 0) / cells.length).toFixed(1)
    );
    const deficitCount = cells.filter((c) => c.deltaPct < 0).length;

    return {
      id: sensor.id,
      name: sensor.hostname,
      kind: 'EDR Sensor',
      ip: sensor.ip,
      platformDetail: `${sensor.os} · ${sensor.kernelEngine}`,
      policySummary: `${isNodePatched ? 5 : enabledPolicyCount}/5 prevention policies · ${sensor.fimEvents.length} FIM watches`,
      statusLabel: isNodePatched ? 'ARTEX Hardened' : sensor.status.toUpperCase(),
      cells,
      avgDeltaPct,
      deficitCount,
      isIncomplete: deficitCount > 0,
      missingControls:
        missingControls.length > 0
          ? missingControls
          : ['All 5 EDR prevention policies & ARTEX runtime controls fully enforced.'],
      recommendedPatchCmd: `aegis-edr policy enforce --host ${sensor.hostname} --memfd --ptrace --unsigned-deny --auto-quarantine`,
      activeAlertsOnNode,
    };
  });

  return [...fwResults, ...edrResults].sort((a, b) => a.avgDeltaPct - b.avgDeltaPct);
}

function buildPrimitiveDrilldownItems(
  primitiveId: ArtexControlId,
  firewalls: FirewallNode[],
  edrSensors: EdrSensor[],
  unmitigatedRpkiCount: number
): DrilldownAuditItem[] {
  const primaryFw = firewalls[0]?.name || 'obsd-gw-edge-alpha';
  const linuxFw = firewalls.find((f) => f.type === 'linux_nftables')?.name || 'lin-ebpf-nft-node01';
  const ngfw = firewalls.find((f) => f.type === 'palo_alto')?.name || 'pa-5450-perimeter-core';
  const edr0 = edrSensors[0]?.hostname || 'k8s-worker-eu-01';
  const edrUnsignedOff = edrSensors.find((e) => !e.preventionPolicy.blockUnsignedBinaries);
  const edrMemfdOff = edrSensors.find((e) => !e.preventionPolicy.blockMemfdExecution);

  switch (primitiveId) {
    case 'ARTEX-DC-01':
      return [
        {
          id: 'dd-dc01-fw',
          category: 'Firewall Rule',
          targetAsset: `${primaryFw} / ${linuxFw}`,
          controlKey: 'PF <bruteforce> & XDP Rate Ceiling',
          currentState: 'max-src-conn-rate 50/5 (no UA fingerprint drop)',
          requiredState: 'max-src-conn-rate 25/5 + XDP artex-enrich/1.0 drop',
          deltaGainPct: 6,
          fixCommand: 'pfctl -f /etc/pf.artex-burst.conf && nft add set inet filter artex_scanners',
        },
        {
          id: 'dd-dc01-edr',
          category: 'EDR Policy',
          targetAsset: edr0,
          controlKey: 'Host Socket Burst Telemetry',
          currentState: 'Audit-only on ephemeral port sweeps',
          requiredState: 'Enforce automatic socket throttle > 40 req/5s',
          deltaGainPct: 4,
          fixCommand: `aegis-edr policy set --host ${edr0} --socket-burst-guard enforce`,
        },
        {
          id: 'dd-dc01-sys',
          category: 'System Setting',
          targetAsset: 'Perimeter BSD/Linux Kernel Stack',
          controlKey: 'sysctl net.ipv4.tcp_syncookies & synproxy',
          currentState: 'SYN backlog timeout 60s (default)',
          requiredState: 'SYN cookies strict + tcp_synack_retries = 2',
          deltaGainPct: 3,
          fixCommand: 'sysctl -w net.ipv4.tcp_syncookies=1 net.ipv4.tcp_synack_retries=2',
        },
      ];
    case 'ARTEX-DC-02':
      return [
        {
          id: 'dd-dc02-fw',
          category: 'Firewall Rule',
          targetAsset: linuxFw,
          controlKey: 'eBPF XDP Runtime Quarantine Map',
          currentState: 'Manual SOAR map insertion only',
          requiredState: 'Direct eBPF LSM -> XDP auto-drop ring buffer link',
          deltaGainPct: 5,
          fixCommand: 'bpftool map pin id 42 /sys/fs/bpf/aegis_lsm_xdp_bridge',
        },
        {
          id: 'dd-dc02-edr',
          category: 'EDR Policy',
          targetAsset: edrMemfdOff?.hostname || edr0,
          controlKey: 'preventionPolicy.blockMemfdExecution & ptraceAntiInjection',
          currentState: edrMemfdOff
            ? 'blockMemfdExecution = false (alert only)'
            : 'LSM audit mode on secondary K8s worker pool',
          requiredState: 'Enforcing SIGKILL on anonymous memfd ELF & ptrace inject',
          deltaGainPct: 7,
          fixCommand: `aegis-edr policy enforce --memfd-block --ptrace-protect --mode strict`,
        },
        {
          id: 'dd-dc02-sys',
          category: 'System Setting',
          targetAsset: 'Linux Kernel 6.11 LSM & Yama',
          controlKey: 'kernel.yama.ptrace_scope & IMA Appraisal',
          currentState: 'ptrace_scope = 1 (restricted)',
          requiredState: 'ptrace_scope = 2 (admin-only) + IMA enforce',
          deltaGainPct: 4,
          fixCommand: 'sysctl -w kernel.yama.ptrace_scope=2 && echo enforce > /sys/kernel/security/ima/policy',
        },
      ];
    case 'ARTEX-DC-03':
      return [
        {
          id: 'dd-dc03-fw',
          category: 'Firewall Rule',
          targetAsset: `${ngfw} / fgt-3600f-datacenter`,
          controlKey: 'DAG-Quarantine-AI & Sovereign RPZ Egress Block',
          currentState: 'EDL refresh 15m · Direct UDP/53 permitted on 1 DMZ VLAN',
          requiredState: 'EDL refresh 60s · Force all DNS via Unbound RPZ sinkhole',
          deltaGainPct: 6,
          fixCommand: 'nft add rule inet filter egress_guard th dport 53 ip daddr != 10.200.0.53 drop',
        },
        {
          id: 'dd-dc03-edr',
          category: 'EDR Policy',
          targetAsset: edr0,
          controlKey: 'preventionPolicy.autoQuarantineOnHighScore',
          currentState: 'Quarantine threshold >= 85 (manual approval on staging)',
          requiredState: 'Zero-touch cgroup freeze & east-west sever >= 75',
          deltaGainPct: 5,
          fixCommand: 'aegis-edr policy set --auto-quarantine-threshold 75 --cgroup-freeze on',
        },
        {
          id: 'dd-dc03-sys',
          category: 'System Setting',
          targetAsset: 'Sovereign Unbound RPZ & JA4 TLS Proxy',
          controlKey: 'DNS High-Entropy TXT Inspection & JA4 Profile',
          currentState: 'TXT query entropy logging only',
          requiredState: 'Auto-NXDOMAIN sinkhole when Shannon entropy > 3.8',
          deltaGainPct: 4,
          fixCommand: 'unbound-control set_option rpz-entropy-block: yes',
        },
      ];
    case 'ARTEX-DC-04':
      return [
        {
          id: 'dd-dc04-fw',
          category: 'Firewall Rule',
          targetAsset: `${primaryFw} (VLAN-9 HSM Zone)`,
          controlKey: 'TCP/1792 NTLS Management Allowlist',
          currentState: 'Broad /24 subnet permitted to oss-hsm-eu-vault01:1792',
          requiredState: 'Strict /32 host allowlist restricted to KMS & HA partners',
          deltaGainPct: 7,
          fixCommand: 'pfctl -t hsm_ntls_allow -T replace 10.200.9.10 10.200.9.11',
        },
        {
          id: 'dd-dc04-edr',
          category: 'EDR Policy',
          targetAsset: edr0,
          controlKey: 'preventionPolicy.ransomwareCanaryShield & FIM Keystore',
          currentState: 'Unremediated FIM drift alerts on 1 host keystore path',
          requiredState: 'Strict FIM lock + canary shield on /etc/pkcs11 & NTLS certs',
          deltaGainPct: 5,
          fixCommand: 'aegis-edr fim-lock --path /etc/nethsm/tls/certs --canary-shield on',
        },
        {
          id: 'dd-dc04-sys',
          category: 'System Setting',
          targetAsset: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) Cluster (EU-PQC-HA01)',
          controlKey: 'Partition Policy 15 (Zeroization Guard) & NTP Stratum-1',
          currentState: 'NTLS clock drift 310ms · Retry lockout at 10 attempts',
          requiredState: 'NTP stratum-1 skew < 20ms · Auto-freeze at 6 failed C_Login',
          deltaGainPct: 6,
          fixCommand: 'nethsm-cli sysconf ntp sync && partition changePolicy -p EU-PQC-HA01 -policy 15 -value 1',
        },
      ];
    case 'ARTEX-DC-05':
      return [
        {
          id: 'dd-dc05-fw',
          category: 'Firewall Rule',
          targetAsset: `${ngfw} / ZTNA Edge Broker`,
          controlKey: 'ML-KEM-768 Tunnel Posture Attestation Tag',
          currentState: 'Legacy PKCS#12 static client certs accepted on staging',
          requiredState: 'Reject non-attested peers; enforce short-lived SVID mTLS',
          deltaGainPct: 6,
          fixCommand: 'aegis-ztna policy set --reject-static-pkcs12 --require-tpm-posture',
        },
        {
          id: 'dd-dc05-edr',
          category: 'EDR Policy',
          targetAsset: edrUnsignedOff?.hostname || edr0,
          controlKey: 'preventionPolicy.blockUnsignedBinaries',
          currentState: edrUnsignedOff
            ? 'blockUnsignedBinaries = false'
            : 'Unsigned binary allowlist contains expired dev cert',
          requiredState: 'Strict code-signature enforcement on all ZTNA-connected peers',
          deltaGainPct: 5,
          fixCommand: 'aegis-edr policy set --block-unsigned-binaries enforce',
        },
        {
          id: 'dd-dc05-sys',
          category: 'System Setting',
          targetAsset: 'SPIFFE / SPIRE Workload Identity Server',
          controlKey: 'X.509 SVID TTL & Automated UA Filter',
          currentState: 'SVID default TTL = 4h (240m)',
          requiredState: 'Ephemeral SVID TTL = 15m + block non-browser agentic UAs',
          deltaGainPct: 4,
          fixCommand: 'spire-server config set default_x509_svid_ttl=15m',
        },
      ];
    case 'ARTEX-DC-06':
    default:
      return [
        {
          id: 'dd-dc06-fw',
          category: 'Firewall Rule',
          targetAsset: `${primaryFw} / fbsd-router-dummynet`,
          controlKey: 'Upstream BGP Route-Map RPKI-STRICT',
          currentState: `${unmitigatedRpkiCount} invalid prefix announcement(s) logged only`,
          requiredState: 'Hard route-map deny 10 on match rpki invalid across all IXPs',
          deltaGainPct: 8,
          fixCommand: 'vtysh -c "conf t" -c "route-map RPKI-STRICT deny 10" -c "match rpki invalid"',
        },
        {
          id: 'dd-dc06-edr',
          category: 'EDR Policy',
          targetAsset: 'BGP Route Collector & BMP Sensor Hosts',
          controlKey: 'FRR / OpenBGPD Config FIM Integrity Watch',
          currentState: 'Polling interval 300s on /etc/frr/bgpd.conf',
          requiredState: 'Real-time kernel inotify FIM lock on routing daemon configs',
          deltaGainPct: 4,
          fixCommand: 'aegis-edr fim-lock --path /etc/frr/bgpd.conf --mode realtime',
        },
        {
          id: 'dd-dc06-sys',
          category: 'System Setting',
          targetAsset: 'APAC / EMEA / AMER RPKI Validators',
          controlKey: 'RTR Cache Refresh & TCP-AO BGP Session Auth',
          currentState: 'RTR sync interval 900s · MD5 legacy auth on 1 peer',
          requiredState: 'RTR sync 180s + RFC 5925 TCP-AO enabled on all eBGP peers',
          deltaGainPct: 4,
          fixCommand: 'rpki-client -v -t 180 && bgpctl reload',
        },
      ];
  }
}

export const ArtexGapAnalysisOverlayD3: React.FC<ArtexGapAnalysisOverlayD3Props> = ({
  isOpen,
  onClose,
  firewalls,
  edrSensors,
  telemetryEvents = [],
  unmitigatedRpkiCount = 2,
  initialPrimitiveId = null,
  initialDrawerOpen = false,
}) => {
  const [scopeFilter, setScopeFilter] = useState<NodeScopeFilter>('all');
  const [patchedNodeIds, setPatchedNodeIds] = useState<string[]>([]);
  const [appliedDrilldownIds, setAppliedDrilldownIds] = useState<Record<string, boolean>>({});
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedPrimitiveId, setSelectedPrimitiveId] = useState<ArtexControlId>(
    initialPrimitiveId || 'ARTEX-DC-04'
  );
  const [isDrilldownDrawerOpen, setIsDrilldownDrawerOpen] = useState<boolean>(initialDrawerOpen);

  const radarWrapRef = useRef<HTMLDivElement | null>(null);
  const radarSvgRef = useRef<SVGSVGElement | null>(null);
  const matrixWrapRef = useRef<HTMLDivElement | null>(null);
  const matrixSvgRef = useRef<SVGSVGElement | null>(null);
  const [radarWidth, setRadarWidth] = useState<number>(360);
  const [matrixWidth, setMatrixWidth] = useState<number>(580);

  // Sync incoming primitive & drawer state whenever overlay opens from radar click
  useEffect(() => {
    if (isOpen) {
      if (initialPrimitiveId) {
        setSelectedPrimitiveId(initialPrimitiveId);
      }
      setIsDrilldownDrawerOpen(initialDrawerOpen);
    }
  }, [isOpen, initialPrimitiveId, initialDrawerOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (isDrilldownDrawerOpen) {
          setIsDrilldownDrawerOpen(false);
        } else {
          onClose();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, isDrilldownDrawerOpen, onClose]);

  // Primitives fully remediated via the Coverage Delta drill-down drawer
  const remediatedPrimitiveIds = useMemo<ArtexControlId[]>(() => {
    const completed: ArtexControlId[] = [];
    for (const spec of ARTEX_PRIMITIVE_SPECS) {
      const items = buildPrimitiveDrilldownItems(spec.id, firewalls, edrSensors, unmitigatedRpkiCount);
      if (items.length > 0 && items.every((it) => appliedDrilldownIds[it.id])) {
        completed.push(spec.id);
      }
    }
    return completed;
  }, [appliedDrilldownIds, firewalls, edrSensors, unmitigatedRpkiCount]);

  const auditedNodes = useMemo(
    () =>
      evaluateFleetNodes({
        firewalls,
        edrSensors,
        telemetryEvents,
        unmitigatedRpkiCount,
        patchedNodeIds,
        remediatedPrimitiveIds,
      }),
    [
      firewalls,
      edrSensors,
      telemetryEvents,
      unmitigatedRpkiCount,
      patchedNodeIds,
      remediatedPrimitiveIds,
    ]
  );

  // Aggregate per-primitive averages for the interactive D3 Radar inside the overlay
  const primitiveRadarData = useMemo(() => {
    return ARTEX_PRIMITIVE_SPECS.map((spec) => {
      const cells = auditedNodes
        .map((n) => n.cells.find((c) => c.primitiveId === spec.id))
        .filter((c): c is NodePrimitiveCell => Boolean(c));
      const avgActual =
        cells.length > 0
          ? Math.round(cells.reduce((acc, c) => acc + c.actualPct, 0) / cells.length)
          : spec.requiredPct;
      const avgDelta = Number((avgActual - spec.requiredPct).toFixed(1));
      const impactedNodes = auditedNodes.filter((n) => {
        const c = n.cells.find((cell) => cell.primitiveId === spec.id);
        return c ? c.deltaPct < 0 : false;
      });
      return {
        ...spec,
        avgActual,
        avgDelta,
        impactedNodesCount: impactedNodes.length,
        impactedNodeNames: impactedNodes.map((n) => n.name),
      };
    });
  }, [auditedNodes]);

  const visibleNodes = useMemo(() => {
    return auditedNodes.filter((n) => {
      if (scopeFilter === 'firewalls') return n.kind === 'Firewall';
      if (scopeFilter === 'edr') return n.kind === 'EDR Sensor';
      if (scopeFilter === 'incomplete') return n.isIncomplete;
      return true;
    });
  }, [auditedNodes, scopeFilter]);

  const selectedNode = useMemo(() => {
    if (selectedNodeId) {
      const found = auditedNodes.find((n) => n.id === selectedNodeId);
      if (found) return found;
    }
    return visibleNodes[0] || auditedNodes[0] || null;
  }, [auditedNodes, visibleNodes, selectedNodeId]);

  const activePrimitiveStats = useMemo(
    () =>
      primitiveRadarData.find((p) => p.id === selectedPrimitiveId) || primitiveRadarData[0],
    [primitiveRadarData, selectedPrimitiveId]
  );

  const drilldownItems = useMemo(
    () =>
      buildPrimitiveDrilldownItems(
        selectedPrimitiveId,
        firewalls,
        edrSensors,
        unmitigatedRpkiCount
      ),
    [selectedPrimitiveId, firewalls, edrSensors, unmitigatedRpkiCount]
  );

  const fleetSummary = useMemo(() => {
    const totalNodes = Math.max(1, auditedNodes.length);
    const avgFleetDelta = Number(
      (auditedNodes.reduce((acc, n) => acc + n.avgDeltaPct, 0) / totalNodes).toFixed(1)
    );
    const incompleteNodes = auditedNodes.filter((n) => n.isIncomplete);
    const worstNode = auditedNodes[0];
    const totalFwRules = firewalls.reduce((acc, f) => acc + f.activeRulesCount, 0);
    const totalEdrPolicies = edrSensors.length * 5;

    return {
      avgFleetDelta,
      incompleteCount: incompleteNodes.length,
      totalNodes: auditedNodes.length,
      worstNode,
      totalControlsAudited: totalFwRules + totalEdrPolicies,
    };
  }, [auditedNodes, firewalls, edrSensors]);

  // Measure responsive SVG wrappers
  useEffect(() => {
    if (!isOpen) return;
    const observers: ResizeObserver[] = [];

    if (radarWrapRef.current) {
      const obs = new ResizeObserver((entries) => {
        for (const entry of entries) {
          const w = Math.floor(entry.contentRect.width);
          if (w > 220) setRadarWidth(w);
        }
      });
      obs.observe(radarWrapRef.current);
      observers.push(obs);
    }

    if (matrixWrapRef.current) {
      const obs = new ResizeObserver((entries) => {
        for (const entry of entries) {
          const w = Math.floor(entry.contentRect.width);
          if (w > 260) setMatrixWidth(w);
        }
      });
      obs.observe(matrixWrapRef.current);
      observers.push(obs);
    }

    return () => observers.forEach((o) => o.disconnect());
  }, [isOpen]);

  // 1. D3.js Interactive Radar Chart (clicking any vertex opens the Coverage Delta Drill-Down Drawer!)
  useEffect(() => {
    if (!isOpen || !radarSvgRef.current) return;
    const svg = d3.select(radarSvgRef.current);
    svg.selectAll('*').remove();

    const width = Math.max(300, radarWidth);
    const height = Math.min(350, Math.max(295, Math.round(width * 0.85)));
    const cx = width / 2;
    const cy = height / 2 + 4;
    const radius = Math.min(width / 2 - 68, height / 2 - 42);

    svg.attr('viewBox', `0 0 ${width} ${height}`).attr('width', '100%').attr('height', height);

    const root = svg.append('g').attr('transform', `translate(${cx}, ${cy})`);
    const count = primitiveRadarData.length;
    const angleSlice = (Math.PI * 2) / count;
    const rScale = d3.scaleLinear().domain([0, 100]).range([0, radius]);

    const pt = (idx: number, pct: number): [number, number] => {
      const a = idx * angleSlice - Math.PI / 2;
      const r = rScale(pct);
      return [Math.cos(a) * r, Math.sin(a) * r];
    };

    const toClosed = (pts: [number, number][]) =>
      pts.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(' ') +
      ' Z';

    [25, 50, 75, 100].forEach((lvl) => {
      const ring = primitiveRadarData.map((_, i) => pt(i, lvl));
      root
        .append('path')
        .attr('d', toClosed(ring))
        .attr('fill', lvl === 100 ? 'rgba(15,23,42,0.45)' : 'none')
        .attr('stroke', lvl === 100 ? '#334155' : '#1e293b')
        .attr('stroke-width', 1);
    });

    const targetPts = primitiveRadarData.map((d, i) => pt(i, d.requiredPct));
    const livePts = primitiveRadarData.map((d, i) => pt(i, d.avgActual));

    // Spokes & clickable axis labels
    primitiveRadarData.forEach((d, i) => {
      const [ex, ey] = pt(i, 100);
      const isSelected = selectedPrimitiveId === d.id;

      root
        .append('line')
        .attr('x1', 0)
        .attr('y1', 0)
        .attr('x2', ex)
        .attr('y2', ey)
        .attr('stroke', isSelected ? '#38bdf8' : '#334155')
        .attr('stroke-width', isSelected ? 1.5 : 1)
        .attr('stroke-dasharray', isSelected ? 'none' : '2,3');

      const [lx, ly] = pt(i, 120);
      const anchor = Math.abs(lx) < 10 ? 'middle' : lx > 0 ? 'start' : 'end';

      const lbl = root
        .append('g')
        .attr('transform', `translate(${lx.toFixed(1)}, ${ly.toFixed(1)})`)
        .style('cursor', 'pointer')
        .on('click', () => {
          setSelectedPrimitiveId(d.id);
          setIsDrilldownDrawerOpen(true);
        });

      lbl
        .append('text')
        .attr('text-anchor', anchor)
        .attr('dy', '-0.2em')
        .attr('fill', isSelected ? '#38bdf8' : '#e2e8f0')
        .attr('font-size', '10.5px')
        .attr('font-weight', isSelected ? '700' : '600')
        .text(d.shortLabel);

      lbl
        .append('text')
        .attr('text-anchor', anchor)
        .attr('dy', '1.05em')
        .attr('fill', d.avgDelta < -6 ? '#f87171' : d.avgDelta < 0 ? '#fbbf24' : '#34d399')
        .attr('font-size', '9.5px')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text(d.avgDelta > 0 ? `+${d.avgDelta}%` : `${d.avgDelta}%`);
    });

    // Required baseline polygon
    root
      .append('path')
      .attr('d', toClosed(targetPts))
      .attr('fill', 'none')
      .attr('stroke', '#f59e0b')
      .attr('stroke-width', 1.5)
      .attr('stroke-dasharray', '4,3');

    // Live fleet polygon
    root
      .append('path')
      .attr('d', toClosed(livePts))
      .attr('fill', 'rgba(34, 211, 238, 0.22)')
      .attr('stroke', '#22d3ee')
      .attr('stroke-width', 2);

    // Deficit bridges & interactive clickable radar nodes
    primitiveRadarData.forEach((d, i) => {
      const [tx, ty] = targetPts[i];
      const [lx, ly] = livePts[i];
      const isSelected = selectedPrimitiveId === d.id;

      if (d.avgDelta < 0) {
        root
          .append('line')
          .attr('x1', lx)
          .attr('y1', ly)
          .attr('x2', tx)
          .attr('y2', ty)
          .attr('stroke', d.avgDelta <= -6 ? '#ef4444' : '#f59e0b')
          .attr('stroke-width', isSelected ? 3.5 : 2.5)
          .attr('stroke-linecap', 'round');
      }

      root
        .append('circle')
        .attr('cx', lx)
        .attr('cy', ly)
        .attr('r', isSelected ? 7 : 5.2)
        .attr('fill', d.avgDelta <= -6 ? '#ef4444' : d.avgDelta < 0 ? '#f59e0b' : '#10b981')
        .attr('stroke', isSelected ? '#f8fafc' : '#0f172a')
        .attr('stroke-width', 2)
        .style('cursor', 'pointer')
        .on('click', () => {
          setSelectedPrimitiveId(d.id);
          setIsDrilldownDrawerOpen(true);
        });
    });
  }, [isOpen, primitiveRadarData, radarWidth, selectedPrimitiveId]);

  // 2. D3.js Node × ARTEX Control Primitive Coverage Delta Matrix
  useEffect(() => {
    if (!isOpen || !matrixSvgRef.current) return;
    const svg = d3.select(matrixSvgRef.current);
    svg.selectAll('*').remove();

    const rows = visibleNodes;
    const cols = ARTEX_PRIMITIVE_SPECS;

    const margin = { top: 44, right: 14, bottom: 14, left: 162 };
    const rowHeight = 35;
    const width = Math.max(480, matrixWidth);
    const innerWidth = Math.max(250, width - margin.left - margin.right);
    const innerHeight = Math.max(120, rows.length * rowHeight);
    const height = innerHeight + margin.top + margin.bottom;

    svg.attr('viewBox', `0 0 ${width} ${height}`).attr('width', '100%').attr('height', height);

    if (rows.length === 0) {
      svg
        .append('text')
        .attr('x', width / 2)
        .attr('y', height / 2)
        .attr('text-anchor', 'middle')
        .attr('fill', '#94a3b8')
        .attr('font-size', '12px')
        .text('All nodes in this filter meet required ARTEX control primitives.');
      return;
    }

    const g = svg.append('g').attr('transform', `translate(${margin.left}, ${margin.top})`);

    const xScale = d3
      .scaleBand<string>()
      .domain(cols.map((c) => c.id))
      .range([0, innerWidth])
      .padding(0.08);

    const yScale = d3
      .scaleBand<string>()
      .domain(rows.map((r) => r.id))
      .range([0, innerHeight])
      .padding(0.14);

    // Clickable Column Headers open Coverage Delta Drill-Down Drawer
    cols.forEach((col) => {
      const cx = (xScale(col.id) ?? 0) + xScale.bandwidth() / 2;
      const isColSelected = selectedPrimitiveId === col.id;
      const hdr = g
        .append('g')
        .attr('transform', `translate(${cx}, -12)`)
        .style('cursor', 'pointer')
        .on('click', () => {
          setSelectedPrimitiveId(col.id);
          setIsDrilldownDrawerOpen(true);
        });

      hdr
        .append('text')
        .attr('text-anchor', 'middle')
        .attr('y', -12)
        .attr('fill', isColSelected ? '#38bdf8' : '#e2e8f0')
        .attr('font-size', '10.5px')
        .attr('font-weight', '600')
        .text(col.shortLabel);

      hdr
        .append('text')
        .attr('text-anchor', 'middle')
        .attr('y', 1)
        .attr('fill', '#64748b')
        .attr('font-size', '9.5px')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text(`Req ${col.requiredPct}%`);
    });

    rows.forEach((node) => {
      const y = yScale(node.id) ?? 0;
      const bh = yScale.bandwidth();
      const isRowSelected = selectedNode?.id === node.id;

      if (isRowSelected) {
        g.append('rect')
          .attr('x', -margin.left + 4)
          .attr('y', y - 2)
          .attr('width', innerWidth + margin.left - 2)
          .attr('height', bh + 4)
          .attr('rx', 6)
          .attr('fill', 'rgba(34, 211, 238, 0.08)')
          .attr('stroke', 'rgba(34, 211, 238, 0.35)')
          .attr('stroke-width', 1);
      }

      const labelG = g
        .append('g')
        .attr('transform', `translate(-10, ${y + bh / 2})`)
        .style('cursor', 'pointer')
        .on('click', () => setSelectedNodeId(node.id));

      labelG
        .append('text')
        .attr('text-anchor', 'end')
        .attr('dy', '-0.12em')
        .attr('fill', isRowSelected ? '#f8fafc' : '#cbd5e1')
        .attr('font-size', '11px')
        .attr('font-weight', isRowSelected ? '700' : '600')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text(node.name.length > 20 ? `${node.name.slice(0, 18)}…` : node.name);

      labelG
        .append('text')
        .attr('text-anchor', 'end')
        .attr('dy', '1.05em')
        .attr('fill', node.kind === 'Firewall' ? '#38bdf8' : '#a78bfa')
        .attr('font-size', '9.5px')
        .text(node.kind);

      node.cells.forEach((cell) => {
        const x = xScale(cell.primitiveId) ?? 0;
        const bw = xScale.bandwidth();

        const fillColor =
          cell.deltaPct <= -10
            ? 'rgba(239, 68, 68, 0.28)'
            : cell.deltaPct < 0
            ? 'rgba(245, 158, 11, 0.22)'
            : 'rgba(16, 185, 129, 0.20)';

        const strokeColor =
          selectedNode?.id === node.id && selectedPrimitiveId === cell.primitiveId
            ? '#38bdf8'
            : cell.deltaPct <= -10
            ? 'rgba(239, 68, 68, 0.65)'
            : cell.deltaPct < 0
            ? 'rgba(245, 158, 11, 0.55)'
            : 'rgba(16, 185, 129, 0.45)';

        const textColor =
          cell.deltaPct <= -10
            ? '#fca5a5'
            : cell.deltaPct < 0
            ? '#fcd34d'
            : '#6ee7b7';

        const cellG = g
          .append('g')
          .style('cursor', 'pointer')
          .on('click', () => {
            setSelectedNodeId(node.id);
            setSelectedPrimitiveId(cell.primitiveId);
            setIsDrilldownDrawerOpen(true);
          });

        cellG
          .append('rect')
          .attr('x', x)
          .attr('y', y)
          .attr('width', bw)
          .attr('height', bh)
          .attr('rx', 5)
          .attr('fill', fillColor)
          .attr('stroke', strokeColor)
          .attr('stroke-width', 1);

        cellG
          .append('text')
          .attr('x', x + bw / 2)
          .attr('y', y + bh / 2 + 4)
          .attr('text-anchor', 'middle')
          .attr('fill', textColor)
          .attr('font-size', '11px')
          .attr('font-weight', '700')
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .text(cell.deltaPct > 0 ? `+${cell.deltaPct}%` : `${cell.deltaPct}%`);
      });
    });
  }, [isOpen, visibleNodes, matrixWidth, selectedNode, selectedPrimitiveId]);

  if (!isOpen) return null;

  const handleTogglePatchNode = (nodeId: string) => {
    setPatchedNodeIds((prev) =>
      prev.includes(nodeId) ? prev.filter((id) => id !== nodeId) : [...prev, nodeId]
    );
  };

  const handlePatchAllIncomplete = () => {
    setPatchedNodeIds(auditedNodes.map((n) => n.id));
  };

  const handleApplyAllPrimitiveDrilldown = () => {
    setAppliedDrilldownIds((prev) => {
      const next = { ...prev };
      for (const item of drilldownItems) {
        next[item.id] = true;
      }
      return next;
    });
  };

  const handleExportGapReport = () => {
    const payload = {
      reportType: 'ARTEX_SECURITY_FRAMEWORK_GAP_ANALYSIS',
      generatedAtUtc: new Date().toISOString(),
      fleetCoverageDeltaPct: fleetSummary.avgFleetDelta,
      incompleteNodesCount: fleetSummary.incompleteCount,
      totalControlsAudited: fleetSummary.totalControlsAudited,
      primitiveCoverageDeltas: primitiveRadarData,
      nodes: auditedNodes.map((n) => ({
        id: n.id,
        name: n.name,
        kind: n.kind,
        ip: n.ip,
        avgCoverageDeltaPct: n.avgDeltaPct,
        deficitPrimitivesCount: n.deficitCount,
        missingControls: n.missingControls,
        recommendedPatchCmd: n.recommendedPatchCmd,
      })),
    };

    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-artex-gap-analysis-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-5 bg-slate-950/85 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="ARTEX Security Framework Gap-Analysis Overlay"
      onClick={onClose}
    >
      <div
        className="relative w-full max-w-7xl max-h-[92vh] bg-slate-900 border border-slate-800 rounded-xl shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Overlay Header */}
        <div className="px-5 py-4 bg-slate-950 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3 shrink-0">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono">
              <span className="text-emerald-400 font-sans font-semibold">
                D3.js Live Fleet Rule &amp; Policy Audit
              </span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">
                {fleetSummary.totalControlsAudited.toLocaleString()} Firewall Rules &amp; EDR Policies
              </span>
              <span aria-hidden="true">·</span>
              <span
                className={`tabular-nums font-semibold ${
                  fleetSummary.incompleteCount > 0 ? 'text-red-400' : 'text-emerald-400'
                }`}
              >
                {fleetSummary.incompleteCount}/{fleetSummary.totalNodes} Nodes Incomplete
              </span>
            </div>
            <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
              <Shield className="w-5 h-5 text-cyan-400 shrink-0" />
              <span>ARTEX Security Framework Gap-Analysis Overlay</span>
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setIsDrilldownDrawerOpen((v) => !v)}
              className={`px-3 py-1.5 rounded-lg border text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap ${
                isDrilldownDrawerOpen
                  ? 'bg-cyan-500/20 border-cyan-500/60 text-cyan-300'
                  : 'bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-200'
              }`}
            >
              <Sliders className="w-3.5 h-3.5 shrink-0" />
              <span>{isDrilldownDrawerOpen ? 'Hide Delta Drawer' : 'Coverage Delta Drawer'}</span>
            </button>

            <button
              type="button"
              onClick={handleExportGapReport}
              className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5 shrink-0" />
              <span>Export JSON</span>
            </button>

            {fleetSummary.incompleteCount > 0 ? (
              <button
                type="button"
                onClick={handlePatchAllIncomplete}
                className="px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
              >
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                <span>Close All Deficits</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => {
                  setPatchedNodeIds([]);
                  setAppliedDrilldownIds({});
                }}
                className="px-3.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
              >
                <RotateCcw className="w-3.5 h-3.5 shrink-0" />
                <span>Reset Baseline</span>
              </button>
            )}

            <button
              type="button"
              onClick={onClose}
              aria-label="Close ARTEX Gap-Analysis Overlay"
              className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-100 cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Body + Slide-Over Coverage Delta Drill-Down Drawer */}
        <div className="relative flex-1 flex overflow-hidden">
          {/* Primary Analytical Pane */}
          <div className="flex-1 p-5 overflow-y-auto space-y-5">
            {/* 4-Column Coverage Delta KPI Strip */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
              <div className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800">
                <div className="text-[11px] font-sans text-slate-400">
                  Real-Time Fleet Coverage Delta
                </div>
                <div
                  className={`text-2xl font-bold tabular-nums mt-1 ${
                    fleetSummary.avgFleetDelta < -5
                      ? 'text-red-400'
                      : fleetSummary.avgFleetDelta < 0
                      ? 'text-amber-300'
                      : 'text-emerald-400'
                  }`}
                >
                  {fleetSummary.avgFleetDelta > 0
                    ? `+${fleetSummary.avgFleetDelta}%`
                    : `${fleetSummary.avgFleetDelta}%`}
                </div>
                <div className="text-[11px] font-sans text-slate-500 mt-0.5">
                  vs. required ARTEX primitive targets
                </div>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800">
                <div className="text-[11px] font-sans text-slate-400">
                  Nodes with Incomplete Coverage
                </div>
                <div
                  className={`text-2xl font-bold tabular-nums mt-1 ${
                    fleetSummary.incompleteCount > 0 ? 'text-amber-300' : 'text-emerald-400'
                  }`}
                >
                  {fleetSummary.incompleteCount}
                  <span className="text-sm font-normal text-slate-500">
                    {' '}
                    / {fleetSummary.totalNodes}
                  </span>
                </div>
                <div className="text-[11px] font-sans text-slate-500 mt-0.5">
                  Firewalls &amp; EDR sensors below target
                </div>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800">
                <div className="text-[11px] font-sans text-slate-400">Highest-Deficit Node</div>
                <div className="text-sm font-bold text-slate-100 truncate mt-1.5">
                  {fleetSummary.worstNode?.name || 'None'}
                </div>
                <div
                  className={`text-xs tabular-nums mt-0.5 ${
                    (fleetSummary.worstNode?.avgDeltaPct ?? 0) < 0
                      ? 'text-red-400'
                      : 'text-emerald-400'
                  }`}
                >
                  Delta:{' '}
                  {(fleetSummary.worstNode?.avgDeltaPct ?? 0) > 0
                    ? `+${fleetSummary.worstNode?.avgDeltaPct}%`
                    : `${fleetSummary.worstNode?.avgDeltaPct ?? 0}%`}
                </div>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800">
                <div className="text-[11px] font-sans text-slate-400">
                  Active Rules &amp; Policies Audited
                </div>
                <div className="text-2xl font-bold text-cyan-300 tabular-nums mt-1">
                  {fleetSummary.totalControlsAudited.toLocaleString()}
                </div>
                <div className="text-[11px] font-sans text-slate-500 mt-0.5">
                  {firewalls.length} Firewalls · {edrSensors.length} EDR Sensors
                </div>
              </div>
            </div>

            {/* Scope Filter Bar */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="inline-flex items-center p-0.5 bg-slate-950 border border-slate-800 rounded-lg text-xs">
                {(
                  [
                    { id: 'all', label: `All Nodes (${auditedNodes.length})` },
                    { id: 'incomplete', label: `Incomplete Only (${fleetSummary.incompleteCount})` },
                    { id: 'firewalls', label: `Firewalls (${firewalls.length})` },
                    { id: 'edr', label: `EDR Sensors (${edrSensors.length})` },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setScopeFilter(tab.id)}
                    className={`px-3 py-1.5 rounded-md font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                      scopeFilter === tab.id
                        ? 'bg-slate-800 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-4 text-[11px] font-mono text-slate-400">
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-3 h-2.5 rounded-sm bg-red-500/40 border border-red-500/80 inline-block" />
                  <span>Critical Deficit (&le;-10%)</span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-3 h-2.5 rounded-sm bg-amber-500/35 border border-amber-500/70 inline-block" />
                  <span>Partial Deficit</span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-3 h-2.5 rounded-sm bg-emerald-500/30 border border-emerald-500/60 inline-block" />
                  <span>Aligned (&ge;0%)</span>
                </span>
              </div>
            </div>

            {/* Synchronized D3 Radar (Click Node -> Expand Coverage Delta Drawer) + Matrix */}
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
              {/* Left: Clickable D3 Radar Chart */}
              <div className="xl:col-span-5 bg-slate-950/60 border border-slate-800 rounded-xl p-4 space-y-2">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-slate-200">
                    ARTEX Control Primitive Radar (D3.js)
                  </span>
                  <span className="text-[11px] font-mono text-cyan-400">
                    Click node to drill down
                  </span>
                </div>
                <div ref={radarWrapRef} className="w-full flex items-center justify-center">
                  <svg
                    ref={radarSvgRef}
                    role="img"
                    aria-label="Interactive D3 radar chart of ARTEX control primitives; click any vertex to open the Coverage Delta drill-down drawer"
                    className="w-full overflow-visible"
                  />
                </div>
                <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] font-mono text-slate-400">
                  <span>
                    Selected:{' '}
                    <strong className="text-cyan-300">{selectedPrimitiveId}</strong>
                  </span>
                  <button
                    type="button"
                    onClick={() => setIsDrilldownDrawerOpen(true)}
                    className="text-emerald-400 hover:text-emerald-300 font-semibold cursor-pointer"
                  >
                    Open Rule / Policy Drill-Down &rarr;
                  </button>
                </div>
              </div>

              {/* Right: D3 Node × Primitive Coverage Delta Matrix */}
              <div className="xl:col-span-7 bg-slate-950/60 border border-slate-800 rounded-xl p-4 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-200">
                    Node × ARTEX Primitive Coverage Delta Matrix (D3.js)
                  </span>
                  <span className="text-[11px] font-mono text-slate-400">
                    Click any cell for delta breakdown
                  </span>
                </div>
                <div ref={matrixWrapRef} className="w-full overflow-x-auto">
                  <svg
                    ref={matrixSvgRef}
                    role="img"
                    aria-label="D3 matrix showing real-time Coverage Delta per fleet node against 6 required ARTEX control primitives"
                    className="w-full"
                  />
                </div>
              </div>
            </div>

            {/* Selected Node Summary Strip */}
            {selectedNode && (
              <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-slate-800">
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                      <span className="text-cyan-300 font-semibold inline-flex items-center gap-1">
                        <Server className="w-3.5 h-3.5" />
                        <span>{selectedNode.kind}</span>
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>{selectedNode.ip}</span>
                      <span aria-hidden="true">·</span>
                      <span>{selectedNode.policySummary}</span>
                      <span aria-hidden="true">·</span>
                      <span
                        className={`font-semibold inline-flex items-center gap-1 ${
                          selectedNode.isIncomplete ? 'text-red-400' : 'text-emerald-400'
                        }`}
                      >
                        {selectedNode.isIncomplete ? (
                          <>
                            <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                            <span className="tabular-nums">
                              {selectedNode.deficitCount} Incomplete Primitives (Avg{' '}
                              {selectedNode.avgDeltaPct}%)
                            </span>
                          </>
                        ) : (
                          <>
                            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                            <span className="tabular-nums">
                              Compliant (+{selectedNode.avgDeltaPct}%)
                            </span>
                          </>
                        )}
                      </span>
                    </div>
                    <h3 className="text-sm font-bold text-slate-100">
                      {selectedNode.name}{' '}
                      <span className="text-xs font-normal text-slate-400">
                        — {selectedNode.platformDetail}
                      </span>
                    </h3>
                  </div>

                  <button
                    type="button"
                    onClick={() => handleTogglePatchNode(selectedNode.id)}
                    className={`px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap shrink-0 border ${
                      patchedNodeIds.includes(selectedNode.id)
                        ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300 hover:bg-emerald-950'
                        : 'bg-cyan-500 border-cyan-400 hover:bg-cyan-400 text-slate-950 font-bold'
                    }`}
                  >
                    {patchedNodeIds.includes(selectedNode.id)
                      ? 'ARTEX Patch Applied (Revert)'
                      : 'Deploy ARTEX Policy Patch'}
                  </button>
                </div>

                <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] text-cyan-300 flex items-start gap-2">
                  <Terminal className="w-3.5 h-3.5 text-slate-500 shrink-0 mt-0.5" />
                  <span className="break-all">{selectedNode.recommendedPatchCmd}</span>
                </div>
              </div>
            )}
          </div>

          {/* Slide-Over Coverage Delta Drill-Down Drawer */}
          {isDrilldownDrawerOpen && activePrimitiveStats && (
            <aside
              aria-label="Coverage Delta Drill-Down Drawer"
              className="w-full sm:w-[440px] lg:w-[480px] shrink-0 bg-slate-950 border-l border-slate-800 flex flex-col overflow-hidden"
            >
              {/* Drawer Header */}
              <div className="px-4 py-3.5 border-b border-slate-800 flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-[11px] font-mono text-slate-400">
                    <span className="text-cyan-300 font-bold">{activePrimitiveStats.id}</span>
                    <span aria-hidden="true">·</span>
                    <span className="tabular-nums">
                      Live {activePrimitiveStats.avgActual}% / Req{' '}
                      {activePrimitiveStats.requiredPct}%
                    </span>
                    <span aria-hidden="true">·</span>
                    <span
                      className={`font-bold tabular-nums ${
                        activePrimitiveStats.avgDelta < 0 ? 'text-red-400' : 'text-emerald-400'
                      }`}
                    >
                      Delta{' '}
                      {activePrimitiveStats.avgDelta > 0
                        ? `+${activePrimitiveStats.avgDelta}%`
                        : `${activePrimitiveStats.avgDelta}%`}
                    </span>
                  </div>
                  <h3 className="text-sm font-bold text-slate-100 mt-0.5">
                    Coverage Delta Drill-Down — {activePrimitiveStats.fullName}
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setIsDrilldownDrawerOpen(false)}
                  aria-label="Close Coverage Delta Drill-Down Drawer"
                  className="p-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-100 cursor-pointer shrink-0"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              {/* Quick Primitive Switcher */}
              <div className="px-4 py-2 border-b border-slate-800 bg-slate-900/50 flex flex-wrap gap-1">
                {ARTEX_PRIMITIVE_SPECS.map((spec) => (
                  <button
                    key={spec.id}
                    type="button"
                    onClick={() => setSelectedPrimitiveId(spec.id)}
                    className={`px-2 py-1 rounded text-[11px] font-mono transition-colors cursor-pointer whitespace-nowrap ${
                      selectedPrimitiveId === spec.id
                        ? 'bg-slate-800 text-cyan-300 font-semibold border border-cyan-500/40'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {spec.shortLabel}
                  </button>
                ))}
              </div>

              {/* Drawer Scrollable Audit Details */}
              <div className="p-4 overflow-y-auto space-y-4 flex-1">
                {/* Impacted Nodes Summary */}
                <div className="text-xs space-y-1">
                  <div className="text-slate-400">
                    Impacted Fleet Nodes ({activePrimitiveStats.impactedNodesCount}):
                  </div>
                  <div className="font-mono text-[11px] text-slate-200 leading-relaxed">
                    {activePrimitiveStats.impactedNodeNames.length > 0
                      ? activePrimitiveStats.impactedNodeNames.join(' · ')
                      : 'All fleet nodes satisfy this ARTEX control primitive.'}
                  </div>
                </div>

                {/* Missing / Misconfigured Firewall Rules, EDR Policies & System Settings */}
                <div className="space-y-3">
                  {drilldownItems.map((item) => {
                    const isFixed = !!appliedDrilldownIds[item.id];
                    const CategoryIcon =
                      item.category === 'Firewall Rule'
                        ? Flame
                        : item.category === 'EDR Policy'
                        ? ShieldAlert
                        : Settings;

                    return (
                      <div
                        key={item.id}
                        className="p-3.5 rounded-lg bg-slate-900 border border-slate-800 space-y-2"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="space-y-0.5 min-w-0">
                            <div className="flex items-center gap-1.5 text-[11px] font-mono">
                              <CategoryIcon
                                className={`w-3.5 h-3.5 shrink-0 ${
                                  item.category === 'Firewall Rule'
                                    ? 'text-amber-400'
                                    : item.category === 'EDR Policy'
                                    ? 'text-purple-400'
                                    : 'text-cyan-400'
                                }`}
                              />
                              <span className="text-slate-300 font-semibold">{item.category}</span>
                              <span className="text-slate-600" aria-hidden="true">·</span>
                              <span className="text-emerald-400 tabular-nums">
                                +{item.deltaGainPct}% Delta
                              </span>
                            </div>
                            <div className="text-xs font-bold text-slate-100">
                              {item.controlKey}
                            </div>
                            <div className="text-[11px] font-mono text-slate-400">
                              Target: {item.targetAsset}
                            </div>
                          </div>

                          <button
                            type="button"
                            onClick={() =>
                              setAppliedDrilldownIds((prev) => ({
                                ...prev,
                                [item.id]: !isFixed,
                              }))
                            }
                            className={`px-2.5 py-1 rounded text-[11px] font-semibold transition-colors cursor-pointer whitespace-nowrap shrink-0 border ${
                              isFixed
                                ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                                : 'bg-slate-800 border-slate-700 text-cyan-300 hover:bg-slate-700'
                            }`}
                          >
                            {isFixed ? 'Remediated' : 'Apply Fix'}
                          </button>
                        </div>

                        <div className="text-[11px] space-y-1 pt-1 border-t border-slate-800/80">
                          <div className="flex items-start gap-1.5">
                            <span className="text-slate-500 shrink-0 w-16">Current:</span>
                            <span className={isFixed ? 'line-through text-slate-500' : 'text-amber-300'}>
                              {item.currentState}
                            </span>
                          </div>
                          <div className="flex items-start gap-1.5">
                            <span className="text-slate-500 shrink-0 w-16">Required:</span>
                            <span className="text-emerald-300">{item.requiredState}</span>
                          </div>
                        </div>

                        <div className="p-2 rounded bg-slate-950 border border-slate-800 font-mono text-[10px] text-cyan-300 break-all">
                          {item.fixCommand}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Drawer Footer */}
              <div className="px-4 py-3 border-t border-slate-800 bg-slate-900/80 flex items-center justify-between gap-2">
                <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                  {drilldownItems.filter((it) => appliedDrilldownIds[it.id]).length}/
                  {drilldownItems.length} Fixes Applied
                </span>
                <button
                  type="button"
                  onClick={handleApplyAllPrimitiveDrilldown}
                  className="px-3 py-1.5 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap"
                >
                  Apply All {activePrimitiveStats.shortLabel} Fixes
                </button>
              </div>
            </aside>
          )}
        </div>
      </div>
    </div>
  );
};
