import { EdrSensor, FirewallNode, TelemetryEvent } from '../types/security';

export type ArtexControlId =
  | 'ARTEX-DC-01'
  | 'ARTEX-DC-02'
  | 'ARTEX-DC-03'
  | 'ARTEX-DC-04'
  | 'ARTEX-DC-05'
  | 'ARTEX-DC-06';

export interface ArtexMitigationStep {
  id: string;
  layer: string;
  controlAction: string;
  enforcementPolicy: string;
  defaultApplied: boolean;
}

export interface ArtexIocMapping {
  controlId: ArtexControlId;
  categoryName: string;
  shortLabel: string;
  defenseLayer: string;
  threatVectorCountered: string;
  enforcementStatus: 'Enforcing' | 'Partial Gap' | 'Active Alert';
  automatedTrigger: string;
  behavioralSignatures: string[];
  mitigationControls: ArtexMitigationStep[];
  estimatedRiskReductionPct: number;
}

export interface ArtexFrameworkPrimitive {
  id: ArtexControlId;
  name: string;
  shortAxisLabel: string;
  defenseLayer: string;
  sovereignTargetPct: number;
  standardTargetPct: number;
  liveAlignmentPct: number;
  fleetMappedSummary: string;
  activeTelemetryAlerts: number;
  gapSummary: string;
  remediationActionLabel: string;
  remediationPolicySnippet: string;
}

export function correlateIocToArtexControl(params: {
  type: 'IPv4' | 'Domain' | 'SHA-256' | 'Open-Source HSM';
  severity: 'critical' | 'high' | 'medium';
  mitreTechniqueId: string;
  mitreTactic: string;
  device: string;
  latestEventMessage: string;
  indicator: string;
}): ArtexIocMapping {
  const msg = params.latestEventMessage.toLowerCase();
  const tactic = params.mitreTactic.toLowerCase();
  const tech = params.mitreTechniqueId.toUpperCase();

  // 1. Open-Source HSM (Nitrokey NetHSM / CrypTech) cryptographic / tamper faults -> ARTEX-DC-04
  if (params.type === 'Open-Source HSM' || msg.includes('luna hsm') || msg.includes('pkcs#11')) {
    return {
      controlId: 'ARTEX-DC-04',
      categoryName: 'HSM & Root Key Custody',
      shortLabel: 'HSM Key Custody',
      defenseLayer: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) · VLAN-9 ACL',
      threatVectorCountered:
        'Automated PKCS#11 credential spraying, PED tamper probing, and NTLS certificate desynchronization.',
      enforcementStatus: params.severity === 'critical' ? 'Active Alert' : 'Partial Gap',
      automatedTrigger: 'Auto-Freeze PKCS#11 Slot (< 4.2s)',
      behavioralSignatures: [
        'PKCS#11 C_Login failure velocity >= 6/min (zeroization guard < 10)',
        'NTLS mutual-TLS client certificate fingerprint mismatch on TCP/1792',
        'PED physical/logical tamper register or NTP stratum-1 drift > 250ms',
      ],
      mitigationControls: [
        {
          id: 'dc04-1',
          layer: 'Perimeter VLAN-9 ACL',
          controlAction: 'Restrict TCP/1792 NTLS ingress strictly to pinned HSM HA partner and KMS IPs',
          enforcementPolicy: 'pfctl -t hsm_ntls_deny -T add 10.200.9.42 && pfctl -k 10.200.9.42',
          defaultApplied: true,
        },
        {
          id: 'dc04-2',
          layer: 'Open-Source HSM (NetHSM / SoftHSMv2) Partition Policy',
          controlAction: 'Freeze Crypto Officer authentication retries prior to 10-attempt hardware zeroization',
          enforcementPolicy: 'nethsm-cli partition changePolicy -p EU-PQC-HA01 -policy 15 -value 1',
          defaultApplied: false,
        },
        {
          id: 'dc04-3',
          layer: 'PQC HA Quorum',
          controlAction: 'Fail over ML-DSA-65 & ML-KEM-1024 envelope wrapping to verified standby node',
          enforcementPolicy: 'vtl haAdmin standbyMembers -set oss-hsm-ha-standby02 -group EU-PQC-HA01',
          defaultApplied: false,
        },
      ],
      estimatedRiskReductionPct: 97,
    };
  }

  // 2. Fileless / In-Memory ELF / Ptrace EDR detections -> ARTEX-DC-02
  if (
    params.type === 'SHA-256' ||
    msg.includes('memfd_create') ||
    msg.includes('ptrace') ||
    tech.startsWith('T1059') ||
    tech.startsWith('T1055')
  ) {
    return {
      controlId: 'ARTEX-DC-02',
      categoryName: 'Runtime & Memory Integrity',
      shortLabel: 'Runtime Integrity',
      defenseLayer: 'eBPF LSM Kernel · Linux XDP',
      threatVectorCountered:
        'Autonomous fileless payload staging (memfd_create), ptrace process injection, and shell worker loops.',
      enforcementStatus: params.severity === 'critical' ? 'Active Alert' : 'Enforcing',
      automatedTrigger: 'eBPF LSM SIGKILL & Cgroup Freeze (< 1.5s)',
      behavioralSignatures: [
        'Anonymous ELF execution via memfd_create without signed IMA digest',
        'Non-debugger ptrace(PTRACE_POKETEXT) attach against Kubernetes runtime PID',
        'Rapid sub-second child shell chaining indicative of automated agent worker loop',
      ],
      mitigationControls: [
        {
          id: 'dc02-1',
          layer: 'AegisCore eBPF LSM',
          controlAction: 'Enforce strict LSM bprm_check_security block on anonymous memfd descriptors',
          enforcementPolicy: 'bpftool prog attach pinned /sys/fs/bpf/aegis_memfd_deny lsm_bprm_check',
          defaultApplied: true,
        },
        {
          id: 'dc02-2',
          layer: 'Workload Cgroup Isolation',
          controlAction: 'Freeze affected container cgroup and dump volatile memory pages for forensic custody',
          enforcementPolicy: 'echo 1 > /sys/fs/cgroup/kubepods.slice/quarantine/cgroup.freeze',
          defaultApplied: false,
        },
        {
          id: 'dc02-3',
          layer: 'SPIFFE / SPIRE Identity',
          controlAction: 'Revoke short-lived workload X.509 SVID immediately to stop lateral reuse',
          enforcementPolicy: 'spire-server entry delete -spiffeID spiffe://aegiscore.eu/ns/prod/worker',
          defaultApplied: false,
        },
      ],
      estimatedRiskReductionPct: 95,
    };
  }

  // 3. Domain C2 Beacons & DNS Tunneling -> ARTEX-DC-03
  if (
    params.type === 'Domain' ||
    msg.includes('dns') ||
    msg.includes('91021') ||
    msg.includes('c2') ||
    tactic.includes('command and control')
  ) {
    return {
      controlId: 'ARTEX-DC-03',
      categoryName: 'Egress & C2 Beacon Isolation',
      shortLabel: 'C2 Egress Isolation',
      defenseLayer: 'NGFW Threat ID · Sovereign RPZ',
      threatVectorCountered:
        'Machine-speed C2 beaconing, malleable TLS callbacks, and high-entropy DNS TXT exfiltration relays.',
      enforcementStatus: params.severity === 'critical' ? 'Active Alert' : 'Enforcing',
      automatedTrigger: 'RPZ Sinkhole & NGFW DAG Drop (< 3.0s)',
      behavioralSignatures: [
        'High-entropy subdomain labels (> 3.8 Shannon bits) on TXT/NULL DNS queries',
        'Periodic sub-second callback jitter matching malleable HTTPS C2 profile',
        'JA4 TLS client fingerprint mismatch against declared User-Agent string',
      ],
      mitigationControls: [
        {
          id: 'dc03-1',
          layer: 'Sovereign Unbound RPZ',
          controlAction: 'Inject malicious C2 domain into sovereign DNS Response Policy Zone sinkhole',
          enforcementPolicy: `unbound-control local_zone "${params.indicator}" always_nxdomain`,
          defaultApplied: true,
        },
        {
          id: 'dc03-2',
          layer: 'Palo Alto PA-5450 / FortiGate',
          controlAction: 'Push indicator to Dynamic Address Group DAG-Quarantine-AI and reset active TLS flows',
          enforcementPolicy: 'request system external-list refresh type domain name EDL-ARTEX-C2-Drop',
          defaultApplied: false,
        },
        {
          id: 'dc03-3',
          layer: 'Egress Telemetry Guard',
          controlAction: 'Block direct outbound TCP/443 and UDP/53 bypassing authenticated corporate proxy',
          enforcementPolicy: 'nft add rule inet filter egress_guard meta l4proto { tcp, udp } th dport 53 drop',
          defaultApplied: false,
        },
      ],
      estimatedRiskReductionPct: 94,
    };
  }

  // 4. BGP / RPKI routing anomalies -> ARTEX-DC-06
  if (msg.includes('bgp') || msg.includes('rpki') || msg.includes('prefix') || msg.includes('roa')) {
    return {
      controlId: 'ARTEX-DC-06',
      categoryName: 'Routing & BGP Trust Guard',
      shortLabel: 'BGP / RPKI Guard',
      defenseLayer: 'RPKI ROA · Upstream Route-Map',
      threatVectorCountered:
        'Invalid prefix announcements, AS-path hijacking, and traffic steering toward adversary transit relays.',
      enforcementStatus: 'Partial Gap',
      automatedTrigger: 'Upstream Route-Map Reject (< 5.0s)',
      behavioralSignatures: [
        'RPKI ROA validation status INVALID from high-risk transit peering ASN',
        'Unexpected origin ASN change or maxLength prefix de-aggregation',
        'Sudden RTT latency spike > 45ms across sovereign IXP peering links',
      ],
      mitigationControls: [
        {
          id: 'dc06-1',
          layer: 'Border BGP Daemon',
          controlAction: 'Reject RPKI-invalid announcements via automated upstream route-map policy',
          enforcementPolicy: 'vtysh -c "conf t" -c "route-map RPKI-STRICT deny 10" -c "match rpki invalid"',
          defaultApplied: true,
        },
        {
          id: 'dc06-2',
          layer: 'RPKI Validator Quorum',
          controlAction: 'Force immediate RTR cache refresh across APAC, EMEA, and AMER validators',
          enforcementPolicy: 'rpki-client -v && bgpctl reload',
          defaultApplied: false,
        },
      ],
      estimatedRiskReductionPct: 93,
    };
  }

  // 5. Credential / ZTNA / Auth probing -> ARTEX-DC-05
  if (
    tactic.includes('credential') ||
    msg.includes('auth') ||
    msg.includes('ztna') ||
    msg.includes('cert') ||
    tech.startsWith('T1110')
  ) {
    return {
      controlId: 'ARTEX-DC-05',
      categoryName: 'ZTNA & Ephemeral Identity',
      shortLabel: 'ZTNA Identity',
      defenseLayer: 'ML-KEM-768 ZTNA · Posture Gate',
      threatVectorCountered:
        'Automated credential stuffing, stolen PKCS#12 token replay, and unverified peer tunnel negotiation.',
      enforcementStatus: 'Partial Gap',
      automatedTrigger: 'ZTNA Session Revocation (< 2.5s)',
      behavioralSignatures: [
        'Automated authentication burst exceeding 25 attempts/10s across distinct principals',
        'Stale or posture-failing endpoint attempting ZTNA ML-KEM-768 tunnel renewal',
        'Non-browser automated User-Agent signature (artex-enrich/1.0, artex-pentest/1.0)',
      ],
      mitigationControls: [
        {
          id: 'dc05-1',
          layer: 'ZTNA Posture Broker',
          controlAction: 'Revoke active peer certificates and require fresh hardware-attested device posture',
          enforcementPolicy: `aegis-ztna peer revoke --source ${params.indicator} --require-attestation`,
          defaultApplied: true,
        },
        {
          id: 'dc05-2',
          layer: 'Identity Rate Limiter',
          controlAction: 'Drop non-interactive automated User-Agent headers and enforce FIDO2 step-up',
          enforcementPolicy: 'nft add element inet filter auth_throttle { ' + params.indicator + ' timeout 6h }',
          defaultApplied: false,
        },
      ],
      estimatedRiskReductionPct: 92,
    };
  }

  // 6. Default IPv4 Perimeter Recon / SYN Flood / Automated Scanner -> ARTEX-DC-01
  return {
    controlId: 'ARTEX-DC-01',
    categoryName: 'Recon & Burst Throttling',
    shortLabel: 'Recon Throttling',
    defenseLayer: 'OpenBSD PF · FreeBSD IPFW · XDP',
    threatVectorCountered:
      'High-velocity automated reconnaissance, port/banner sweeping, and SYN/connection-rate saturation.',
    enforcementStatus: params.severity === 'critical' ? 'Active Alert' : 'Enforcing',
    automatedTrigger: 'PF <bruteforce> & XDP Drop (< 1.0s)',
    behavioralSignatures: [
      'Connection rate exceeding 50 new TCP SYN flows per 5 seconds from single /32',
      'Automated vulnerability scanner User-Agent fingerprint (artex-enrich/1.0 / scanner sweep)',
      'Sequential port and TLS SNI enumeration across perimeter DMZ subnets',
    ],
    mitigationControls: [
      {
        id: 'dc01-1',
        layer: 'OpenBSD PF Perimeter',
        controlAction: 'Add offending IPv4 to persistent <bruteforce> drop table and flush active state table',
        enforcementPolicy: `pfctl -t bruteforce -T add ${params.indicator} && pfctl -k ${params.indicator}`,
        defaultApplied: true,
      },
      {
        id: 'dc01-2',
        layer: 'Linux eBPF XDP Fabric',
        controlAction: 'Drop source packets at NIC driver line-rate before kernel sk_buff allocation',
        enforcementPolicy: `nft add element inet filter c2_blacklist { ${params.indicator} timeout 24h }`,
        defaultApplied: false,
      },
      {
        id: 'dc01-3',
        layer: 'FreeBSD Dummynet Shaper',
        controlAction: 'Throttle neighboring /24 scanner subnet to 20 Mbit/s quarantine queue',
        enforcementPolicy: `ipfw table 2 add ${params.indicator}/32`,
        defaultApplied: false,
      },
    ],
    estimatedRiskReductionPct: 96,
  };
}

export function computeArtexFrameworkPrimitives(params: {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents: TelemetryEvent[];
  activeRpkiRejectionsCount: number;
  unmitigatedRpkiCount: number;
  remediatedLayerIds: ArtexControlId[];
}): ArtexFrameworkPrimitive[] {
  const {
    firewalls,
    edrSensors,
    telemetryEvents,
    activeRpkiRejectionsCount,
    unmitigatedRpkiCount,
    remediatedLayerIds,
  } = params;

  const isRemediated = (id: ArtexControlId) => remediatedLayerIds.includes(id);

  const enforcingFwCount = firewalls.filter((f) => f.status === 'enforcing').length;
  const totalFw = Math.max(1, firewalls.length);
  const fwRatio = enforcingFwCount / totalFw;

  const healthyEdrCount = edrSensors.filter((e) => e.status === 'online').length;
  const totalEdr = Math.max(1, edrSensors.length);
  const edrRatio = healthyEdrCount / totalEdr;

  const reconAlerts = telemetryEvents.filter(
    (e) =>
      (e.severity === 'critical' || e.severity === 'high') &&
      (e.message.toLowerCase().includes('syn') ||
        e.message.toLowerCase().includes('overload') ||
        e.message.toLowerCase().includes('scan') ||
        e.platform === 'OpenBSD' ||
        e.platform === 'FreeBSD')
  ).length;

  const runtimeAlerts = telemetryEvents.filter(
    (e) =>
      (e.severity === 'critical' || e.severity === 'high') &&
      (e.platform === 'EDR' ||
        e.message.toLowerCase().includes('memfd') ||
        e.message.toLowerCase().includes('ptrace'))
  ).length;

  const c2Alerts = telemetryEvents.filter(
    (e) =>
      (e.severity === 'critical' || e.severity === 'high') &&
      (e.message.includes('91021') ||
        e.proto === 'DNS' ||
        e.message.toLowerCase().includes('c2') ||
        e.message.toLowerCase().includes('edge-sync'))
  ).length;

  const hsmAlerts = telemetryEvents.filter(
    (e) =>
      e.platform === 'OpenHSM' ||
      e.device.toLowerCase().includes('oss-hsm') ||
      e.message.toLowerCase().includes('open-source hsm')
  ).length;

  const ztnaAlerts = telemetryEvents.filter(
    (e) =>
      e.message.toLowerCase().includes('ztna') ||
      e.message.toLowerCase().includes('auth') ||
      e.message.toLowerCase().includes('cert')
  ).length;

  const clamp = (val: number) => Math.max(48, Math.min(100, Math.round(val)));

  // Live alignment scores reflect real fleet state + active unmitigated telemetry pressure
  const dc01Live = isRemediated('ARTEX-DC-01')
    ? 97
    : clamp(82 + fwRatio * 12 - Math.min(8, reconAlerts * 2));
  const dc02Live = isRemediated('ARTEX-DC-02')
    ? 98
    : clamp(78 + edrRatio * 15 - Math.min(10, runtimeAlerts * 3));
  const dc03Live = isRemediated('ARTEX-DC-03')
    ? 96
    : clamp(84 + fwRatio * 9 - Math.min(12, c2Alerts * 3));
  const dc04Live = isRemediated('ARTEX-DC-04')
    ? 99
    : clamp(86 - Math.min(16, Math.max(1, hsmAlerts) * 5));
  const dc05Live = isRemediated('ARTEX-DC-05')
    ? 95
    : clamp(74 + edrRatio * 10 - Math.min(8, ztnaAlerts * 2));
  const dc06Live = isRemediated('ARTEX-DC-06')
    ? 97
    : clamp(81 + activeRpkiRejectionsCount * 4 - unmitigatedRpkiCount * 5);

  return [
    {
      id: 'ARTEX-DC-01',
      name: 'Recon & Burst Throttling',
      shortAxisLabel: 'Recon Throttle',
      defenseLayer: 'OpenBSD PF · FreeBSD IPFW · Linux XDP',
      sovereignTargetPct: 95,
      standardTargetPct: 88,
      liveAlignmentPct: dc01Live,
      fleetMappedSummary: `${enforcingFwCount}/${firewalls.length} perimeter firewalls enforcing <bruteforce> & XDP sets`,
      activeTelemetryAlerts: reconAlerts,
      gapSummary: isRemediated('ARTEX-DC-01')
        ? 'All perimeter gateways enforce sub-second burst rate limits and automated scanner UA drops.'
        : 'Edge burst rate limits require synchronized XDP drop thresholds across secondary DMZ routers.',
      remediationActionLabel: 'Sync XDP & PF Burst Limits',
      remediationPolicySnippet: 'pfctl -t bruteforce -T expire 3600 && nft flush set inet filter syn_violators',
    },
    {
      id: 'ARTEX-DC-02',
      name: 'Runtime & Memory Integrity',
      shortAxisLabel: 'Runtime LSM',
      defenseLayer: 'AegisCore eBPF LSM · Kernel YARA',
      sovereignTargetPct: 96,
      standardTargetPct: 90,
      liveAlignmentPct: dc02Live,
      fleetMappedSummary: `${healthyEdrCount}/${edrSensors.length} eBPF LSM sensors active across Linux/K8s nodes`,
      activeTelemetryAlerts: runtimeAlerts,
      gapSummary: isRemediated('ARTEX-DC-02')
        ? 'Strict memfd_create and ptrace syscall blocking active fleet-wide with zero coverage gaps.'
        : 'Active in-memory ELF & ptrace telemetry triggers indicate 1 worker pool running audit-only LSM mode.',
      remediationActionLabel: 'Enforce Strict eBPF LSM',
      remediationPolicySnippet: 'aegis-edr policy set --mode enforcing --block-memfd --block-ptrace-inject',
    },
    {
      id: 'ARTEX-DC-03',
      name: 'Egress & C2 Beacon Isolation',
      shortAxisLabel: 'C2 Isolation',
      defenseLayer: 'Palo Alto DAG · FortiGate STIX · RPZ',
      sovereignTargetPct: 94,
      standardTargetPct: 86,
      liveAlignmentPct: dc03Live,
      fleetMappedSummary: `Dynamic Address Groups & RPZ sinkhole active across ${firewalls.length} gateways`,
      activeTelemetryAlerts: c2Alerts,
      gapSummary: isRemediated('ARTEX-DC-03')
        ? 'All egress TLS and DNS TXT relays inspected with synchronized JA4 and RPZ sinkhole enforcement.'
        : 'Malleable HTTPS C2 & high-entropy DNS TXT detections need real-time EDL propagation to branch gateways.',
      remediationActionLabel: 'Push Global RPZ & DAG Sync',
      remediationPolicySnippet: 'aegis-ngfw sync-edl --feed ARTEX-C2-DROP --rpz-sinkhole enforce',
    },
    {
      id: 'ARTEX-DC-04',
      name: 'HSM & Root Key Custody',
      shortAxisLabel: 'HSM Custody',
      defenseLayer: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) · EU-PQC-HA01',
      sovereignTargetPct: 98,
      standardTargetPct: 92,
      liveAlignmentPct: dc04Live,
      fleetMappedSummary: '4-node European Open-Source HSM (NetHSM / SoftHSMv2) cluster · ML-KEM-1024 & ML-DSA-65 active',
      activeTelemetryAlerts: hsmAlerts,
      gapSummary: isRemediated('ARTEX-DC-04')
        ? 'All 4 Open-Source HSM (NetHSM / SoftHSMv2) nodes synced in HA quorum with strict VLAN-9 NTLS cert pinning and clear PED sensors.'
        : 'Detected PKCS#11 login spray & NTLS clock drift create a critical cryptographic custody gap on Vault 01.',
      remediationActionLabel: 'Pin NTLS & Re-Sync HA Quorum',
      remediationPolicySnippet: 'vtl haAdmin synchronize -group EU-PQC-HA01 && pfctl -t hsm_ntls_only -T replace',
    },
    {
      id: 'ARTEX-DC-05',
      name: 'ZTNA & Ephemeral Identity',
      shortAxisLabel: 'ZTNA Identity',
      defenseLayer: 'ML-KEM-768 Tunnels · Posture Broker',
      sovereignTargetPct: 92,
      standardTargetPct: 85,
      liveAlignmentPct: dc05Live,
      fleetMappedSummary: 'Continuous device posture checks gating ML-KEM-768 ZTNA peers',
      activeTelemetryAlerts: ztnaAlerts,
      gapSummary: isRemediated('ARTEX-DC-05')
        ? 'Short-lived SPIFFE SVIDs (15m TTL) and strict hardware attestation enforced across all ZTNA peers.'
        : 'Legacy long-lived PKCS#12 client certificates remain accepted on 2 non-critical staging ZTNA relays.',
      remediationActionLabel: 'Enforce 15m Ephemeral SVIDs',
      remediationPolicySnippet: 'aegis-ztna policy set --max-cert-ttl 15m --reject-unverified-posture',
    },
    {
      id: 'ARTEX-DC-06',
      name: 'Routing & BGP Trust Guard',
      shortAxisLabel: 'BGP / RPKI',
      defenseLayer: 'Regional RPKI Validators · Route-Maps',
      sovereignTargetPct: 95,
      standardTargetPct: 88,
      liveAlignmentPct: dc06Live,
      fleetMappedSummary: `${activeRpkiRejectionsCount} active upstream route-map rejections · ${unmitigatedRpkiCount} open invalid prefixes`,
      activeTelemetryAlerts: unmitigatedRpkiCount,
      gapSummary: isRemediated('ARTEX-DC-06')
        ? 'Strict RPKI-invalid drop route-maps active across all APAC, EMEA, and AMER peering points.'
        : `${unmitigatedRpkiCount} invalid BGP prefix announcement(s) remain unmitigated on upstream peering sessions.`,
      remediationActionLabel: 'Deploy Strict RPKI Drop Maps',
      remediationPolicySnippet: 'aegis-bgp rpki-enforce --regions APAC,EMEA,AMER --action drop-invalid',
    },
  ];
}
