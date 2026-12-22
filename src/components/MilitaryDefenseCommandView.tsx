import React, { useState, useEffect, useMemo } from 'react';
import {
  ShieldAlert,
  Clock,
  Radio,
  Lock,
  Server,
  Cloud,
  Copy,
  Check,
  Download,
  Send,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  RefreshCw,
  KeyRound,
  Cpu,
  Network,
  FileJson,
  Eye,
  EyeOff,
  Shield,
  Zap,
  WifiOff,
  Activity,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import {
  FirewallNode,
  EdrSensor,
  TelemetryEvent,
  IncidentAnalysisResult,
} from '../types/security';
import { useZuluClock, formatZuluIso, formatZuluTime } from '../utils/zuluTime';
import { AppNavTab } from './TopNav';
import {
  BlackOpsEmconPosture,
  BlackOpsTacticalVisualEngine,
} from './BlackOpsTacticalVisualEngine';

export type InfoconLevel = 5 | 4 | 3 | 2 | 1;
type DefenseSubTab = 'infocon' | 'openstack' | 'timing' | 'cds' | 'emcon_stix' | 'blackops_ops';
type TlpLevel = 'TLP:CLEAR' | 'TLP:GREEN' | 'TLP:AMBER' | 'TLP:AMBER+STRICT' | 'TLP:RED';
type ClassificationMarking =
  | 'UNCLASSIFIED'
  | 'DIFFUSION RESTREINTE'
  | 'NATO RESTRICTED'
  | 'NATO SECRET'
  | 'EU SECRET';
type EmconLevel = 0 | 1 | 2 | 3;

interface MilitaryDefenseCommandViewProps {
  infoconLevel: InfoconLevel;
  onChangeInfoconLevel: (level: InfoconLevel) => void;
  isAutonomousMode: boolean;
  onToggleAutonomousMode: () => void;
  onExecuteSoarRemediation: () => void;
  isSoarExecuting: boolean;
  latestAnalysis: IncidentAnalysisResult | null;
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  onQuarantineIp?: (ip: string) => void;
  onNavigateTab?: (tab: AppNavTab) => void;
}

interface InfoconProfile {
  level: InfoconLevel;
  codeName: string;
  label: string;
  colorText: string;
  colorBorder: string;
  colorBg: string;
  firewallPosture: string;
  pqcRekeyInterval: string;
  openstackPolicy: string;
  soarAuthority: string;
  roeSummary: string;
}

const INFOCON_PROFILES: Record<InfoconLevel, InfoconProfile> = {
  5: {
    level: 5,
    codeName: 'NORMAL',
    label: 'Normal Readiness',
    colorText: 'text-emerald-300',
    colorBorder: 'border-emerald-500/40',
    colorBg: 'bg-emerald-500/10',
    firewallPosture: 'Standard stateful inspection · Baseline synproxy thresholds',
    pqcRekeyInterval: '60 min (ML-KEM-768 + X25519 Hybrid)',
    openstackPolicy: 'Neutron default egress · Continuous Keystone audit',
    soarAuthority: 'Human-in-the-loop approval for perimeter isolation',
    roeSummary: 'Peacetime baseline telemetry collection with routine compliance sweeps.',
  },
  4: {
    level: 4,
    codeName: 'INCREASED',
    label: 'Increased Vigilance',
    colorText: 'text-cyan-300',
    colorBorder: 'border-cyan-500/40',
    colorBg: 'bg-cyan-500/10',
    firewallPosture: 'Tightened rate-limits · Strict RPKI BGP validation enabled',
    pqcRekeyInterval: '30 min (ML-KEM-768 + ML-DSA-65)',
    openstackPolicy: 'Neutron OVN anti-spoof strict · Keystone MFA token TTL 15m',
    soarAuthority: 'Automated IP blocklists · Operator confirmation for host isolation',
    roeSummary: 'Heightened regional cyber activity detected. Enhanced threat-hunting posture active.',
  },
  3: {
    level: 3,
    codeName: 'ROUND-THE-CLOCK',
    label: 'Round-the-Clock Monitoring',
    colorText: 'text-amber-300',
    colorBorder: 'border-amber-500/40',
    colorBg: 'bg-amber-500/10',
    firewallPosture: 'eBPF/XDP aggressive drop · Non-essential ingress ports sealed',
    pqcRekeyInterval: '15 min (ML-KEM-1024 Enforced)',
    openstackPolicy: 'Auto-revoke anomalous Keystone app credentials · Floating-IP freeze',
    soarAuthority: 'Autonomous Tier-1 containment · 15-second MTTM ceiling',
    roeSummary: 'Confirmed adversary reconnaissance against sovereign cloud or critical defense enclaves.',
  },
  2: {
    level: 2,
    codeName: 'ENHANCED',
    label: 'Enhanced Attack Mitigation',
    colorText: 'text-orange-300',
    colorBorder: 'border-orange-500/40',
    colorBg: 'bg-orange-500/10',
    firewallPosture: 'Strict allowlist-only egress · Hardware optical diode unidirectional lock',
    pqcRekeyInterval: '5 min (ML-KEM-1024 + Hardware QKD Seed)',
    openstackPolicy: 'OVN East-West micro-quarantine · Nova suspect VMs isolated to VLAN 999',
    soarAuthority: 'Full Autonomous Zero-Touch SOAR forced ON · Pre-emptive containment',
    roeSummary: 'Active multi-vector intrusion in progress. Mission-essential services prioritized.',
  },
  1: {
    level: 1,
    codeName: 'MAXIMUM',
    label: 'Maximum Defense Readiness',
    colorText: 'text-rose-300',
    colorBorder: 'border-rose-500/50',
    colorBg: 'bg-rose-500/12',
    firewallPosture: 'Bunker Mode: Drop all non-authenticated external peers · Air-gap failover',
    pqcRekeyInterval: '60 sec ephemeral ML-KEM-1024 + Barbican HSM Zeroization ready',
    openstackPolicy: 'Full Neutron perimeter seal · Ironic TPM PCR lock · Swift WORM immutable freeze',
    soarAuthority: 'Full Autonomous Active Defense · Instant kernel/OVN isolation without delay',
    roeSummary: 'Imminent or active strategic cyberattack on national defense infrastructure.',
  },
};

interface OpenStackPortEntry {
  id: string;
  tenant: string;
  provider: 'OVHcloud SecNumCloud' | 'Open Telekom Cloud' | 'Air-Gapped OpenStack';
  instanceName: string;
  fixedIp: string;
  floatingIp: string | null;
  securityGroup: string;
  status: 'ACTIVE' | 'QUARANTINED';
}

interface KeystoneCredentialEntry {
  id: string;
  name: string;
  project: string;
  provider: string;
  anomalyScore: number;
  lastOriginIp: string;
  status: 'ACTIVE' | 'ANOMALOUS' | 'REVOKED';
}

interface IronicNodeAttestation {
  id: string;
  hostname: string;
  enclave: string;
  pcr0Expected: string;
  pcr0Observed: string;
  pcr7State: 'VERIFIED' | 'DRIFT_DETECTED';
  vlan: string;
  luks2BarbicanKey: string;
  status: 'ATTESTED' | 'ISOLATED_VLAN_999';
}

interface CdsTransferItem {
  id: string;
  timestampZ: string;
  sourceDomain: string;
  destDomain: string;
  payloadName: string;
  marking: ClassificationMarking;
  tlp: TlpLevel;
  schemaValid: boolean;
  dirtyWordHits: string[];
  mlDsaSignature: 'VALID' | 'MISMATCH';
  decision: 'PENDING' | 'RELEASED' | 'QUARANTINED';
}

interface TaxiiReceipt {
  id: string;
  timestampZ: string;
  collection: string;
  objectCount: number;
  status: string;
  digest: string;
}

const INITIAL_OPENSTACK_PORTS: OpenStackPortEntry[] = [
  {
    id: 'port-ovn-88a1',
    tenant: 'def-c2-prod',
    provider: 'OVHcloud SecNumCloud',
    instanceName: 'nova-edge-proxy-gra01',
    fixedIp: '10.42.10.14',
    floatingIp: '51.91.114.88',
    securityGroup: 'sg-secnum-edge-ingress',
    status: 'ACTIVE',
  },
  {
    id: 'port-ovn-92c4',
    tenant: 'bsi-analytics',
    provider: 'Open Telekom Cloud',
    instanceName: 'ecs-telemetry-ingest-02',
    fixedIp: '10.64.22.41',
    floatingIp: '80.158.42.19',
    securityGroup: 'sg-otc-zero-trust',
    status: 'ACTIVE',
  },
  {
    id: 'port-ovn-03f9',
    tenant: 'enclave-classified',
    provider: 'Air-Gapped OpenStack',
    instanceName: 'nova-gpu-inference-04',
    fixedIp: '10.99.4.19',
    floatingIp: null,
    securityGroup: 'sg-airgap-strict-eastwest',
    status: 'ACTIVE',
  },
];

const INITIAL_KEYSTONE_CREDS: KeystoneCredentialEntry[] = [
  {
    id: 'appcred-9f12a4',
    name: 'ci-terraform-neutron-sync',
    project: 'def-c2-prod (OVHcloud)',
    provider: 'OVHcloud SecNumCloud',
    anomalyScore: 91,
    lastOriginIp: '198.51.100.187',
    status: 'ANOMALOUS',
  },
  {
    id: 'appcred-4c88e1',
    name: 'barbican-luks2-rotator',
    project: 'enclave-classified (Air-Gap)',
    provider: 'Air-Gapped OpenStack',
    anomalyScore: 6,
    lastOriginIp: '10.99.0.12',
    status: 'ACTIVE',
  },
  {
    id: 'appcred-7d30b5',
    name: 'otc-swift-worm-archiver',
    project: 'bsi-analytics (OTC)',
    provider: 'Open Telekom Cloud',
    anomalyScore: 14,
    lastOriginIp: '10.64.0.8',
    status: 'ACTIVE',
  },
];

const INITIAL_IRONIC_NODES: IronicNodeAttestation[] = [
  {
    id: 'ironic-bm-01',
    hostname: 'bm-h100-enclave-01.def.local',
    enclave: 'Air-Gapped OpenStack (Paris Vault)',
    pcr0Expected: '8a4f2c91...e71b',
    pcr0Observed: '8a4f2c91...e71b',
    pcr7State: 'VERIFIED',
    vlan: 'VLAN 110 (Red Enclave)',
    luks2BarbicanKey: 'hsm-key-2026-q4-v3 (FIPS 140-3 L3)',
    status: 'ATTESTED',
  },
  {
    id: 'ironic-bm-02',
    hostname: 'bm-ovn-gw-gra02.ovh.sovereign',
    enclave: 'OVHcloud SecNumCloud (GRA)',
    pcr0Expected: '4d90e11c...902a',
    pcr0Observed: '4d90e11c...902a',
    pcr7State: 'VERIFIED',
    vlan: 'VLAN 204 (OVN Transit)',
    luks2BarbicanKey: 'hsm-key-ovh-snc-09 (FIPS 140-3 L3)',
    status: 'ATTESTED',
  },
  {
    id: 'ironic-bm-03',
    hostname: 'bm-worker-de-fra03.otc.local',
    enclave: 'Open Telekom Cloud (eu-de)',
    pcr0Expected: '1b77c309...fa11',
    pcr0Observed: '9e21f804...cc02',
    pcr7State: 'DRIFT_DETECTED',
    vlan: 'VLAN 312 (DMZ Compute)',
    luks2BarbicanKey: 'hsm-key-otc-c5-12 (FIPS 140-3 L3)',
    status: 'ATTESTED',
  },
];

const INITIAL_CDS_QUEUE: CdsTransferItem[] = [
  {
    id: 'CDS-DIODE-4401',
    timestampZ: '08:14:22Z',
    sourceDomain: 'RED ENCLAVE (NATO SECRET)',
    destDomain: 'AMBER SOC COALITION',
    payloadName: 'stix_ioc_summary_sanitized.json',
    marking: 'NATO RESTRICTED',
    tlp: 'TLP:AMBER',
    schemaValid: true,
    dirtyWordHits: [],
    mlDsaSignature: 'VALID',
    decision: 'PENDING',
  },
  {
    id: 'CDS-DIODE-4402',
    timestampZ: '08:19:05Z',
    sourceDomain: 'RED ENCLAVE (EU SECRET)',
    destDomain: 'PARTNER SIEM (UNCLASS)',
    payloadName: 'raw_memory_dump_pid49102.log',
    marking: 'EU SECRET',
    tlp: 'TLP:RED',
    schemaValid: false,
    dirtyWordHits: ['EU SECRET', 'CRYPTO-KEY', 'BARBICAN-ROOT'],
    mlDsaSignature: 'VALID',
    decision: 'QUARANTINED',
  },
  {
    id: 'CDS-DIODE-4403',
    timestampZ: '08:26:49Z',
    sourceDomain: 'OT SCADA DIODE (PURDUE L2)',
    destDomain: 'SIEM ARCHIVE (SWIFT WORM)',
    payloadName: 'modbus_anomaly_telemetry_batch.xml',
    marking: 'DIFFUSION RESTREINTE',
    tlp: 'TLP:GREEN',
    schemaValid: true,
    dirtyWordHits: [],
    mlDsaSignature: 'VALID',
    decision: 'PENDING',
  },
];

const TEMPEST_RACKS = [
  {
    zone: 'Zone 0 (NATO SDIP-27 Level A)',
    rackId: 'RACK-DEF-PAR-01',
    workload: 'Air-Gapped OpenStack Control Plane & Barbican HSM',
    attenuationDb: 104.2,
    minRequiredDb: 100,
    redBlackSeparation: '2.4m Fiber-Only Optical Isolation',
    status: 'COMPLIANT',
  },
  {
    zone: 'Zone 1 (NATO SDIP-27 Level B)',
    rackId: 'RACK-SOC-GRA-04',
    workload: 'OVHcloud SecNumCloud OVN Border & Optical Diode',
    attenuationDb: 86.5,
    minRequiredDb: 80,
    redBlackSeparation: '1.2m Shielded Conduit + Waveguide Filters',
    status: 'COMPLIANT',
  },
  {
    zone: 'Zone 2 (NATO SDIP-27 Level C)',
    rackId: 'RACK-OTC-FRA-07',
    workload: 'Open Telekom Cloud BSI C5 Edge Collectors',
    attenuationDb: 64.8,
    minRequiredDb: 60,
    redBlackSeparation: '0.6m Shielded Rack Enclosure + Power Line Filter',
    status: 'COMPLIANT',
  },
];

const DIRTY_WORDS = ['SECRET', 'TOP SECRET', 'NATO SECRET', 'EU SECRET', 'NOFORN', 'CRYPTO-KEY', 'BARBICAN-ROOT', 'PRIVATE KEY'];

export const MilitaryDefenseCommandView: React.FC<MilitaryDefenseCommandViewProps> = ({
  infoconLevel,
  onChangeInfoconLevel,
  isAutonomousMode,
  onToggleAutonomousMode,
  onExecuteSoarRemediation,
  isSoarExecuting,
  latestAnalysis,
  telemetryEvents,
  firewalls,
  edrSensors,
  onQuarantineIp,
  onNavigateTab,
}) => {
  const zuluClock = useZuluClock();
  const [activeSubTab, setActiveSubTab] = useState<DefenseSubTab>('infocon');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // OpenStack Control Plane State
  const [osPorts, setOsPorts] = useState<OpenStackPortEntry[]>(INITIAL_OPENSTACK_PORTS);
  const [keystoneCreds, setKeystoneCreds] = useState<KeystoneCredentialEntry[]>(INITIAL_KEYSTONE_CREDS);
  const [ironicNodes, setIronicNodes] = useState<IronicNodeAttestation[]>(INITIAL_IRONIC_NODES);
  const [hsmKeyEpoch, setHsmKeyEpoch] = useState<number>(42);
  const [swiftWormLocked, setSwiftWormLocked] = useState<boolean>(true);
  const [lastOpenStackCli, setLastOpenStackCli] = useState<string>(
    'openstack security group list --project def-c2-prod && ovn-nbctl show'
  );

  // PTP / GNSS Holdover Watch State
  const [gnssSpoofDrill, setGnssSpoofDrill] = useState<boolean>(false);
  const [holdoverSecondsElapsed, setHoldoverSecondsElapsed] = useState<number>(0);
  const [ptpSeries, setPtpSeries] = useState<Array<{ timeZ: string; offsetNs: number; csacDriftNs: number }>>(() => {
    const base = Date.now();
    return Array.from({ length: 14 }, (_, idx) => {
      const dt = new Date(base - (13 - idx) * 2000);
      return {
        timeZ: formatZuluTime(dt),
        offsetNs: Number((8 + Math.sin(idx * 0.7) * 4.5).toFixed(1)),
        csacDriftNs: Number((6 + Math.cos(idx * 0.5) * 2.1).toFixed(1)),
      };
    });
  });

  // CDS Optical Diode & Classification State
  const [activeTlp, setActiveTlp] = useState<TlpLevel>('TLP:AMBER+STRICT');
  const [activeMarking, setActiveMarking] = useState<ClassificationMarking>('NATO RESTRICTED');
  const [cdsQueue, setCdsQueue] = useState<CdsTransferItem[]>(INITIAL_CDS_QUEUE);
  const [selectedCdsId, setSelectedCdsId] = useState<string>(INITIAL_CDS_QUEUE[0].id);
  const [dirtyWordProbe, setDirtyWordProbe] = useState<string>(
    'FWD: Telemetry alert 198.51.100.187 — cleared for coalition sharing (no CRYPTO-KEY payload)'
  );

  // EMCON / TEMPEST & STIX/TAXII State
  const [emconLevel, setEmconLevel] = useState<EmconLevel>(1);
  const [taxiiCollection, setTaxiiCollection] = useState<string>('NATO NCIRC · /collections/nato-cti-2.1/');
  const [taxiiReceipts, setTaxiiReceipts] = useState<TaxiiReceipt[]>([
    {
      id: 'TAXII-202-8810',
      timestampZ: '08:05:14Z',
      collection: 'NATO NCIRC · /collections/nato-cti-2.1/',
      objectCount: 7,
      status: '202 ACCEPTED (ML-DSA-65 Verified)',
      digest: 'sha256:4f81c92a...9e02',
    },
  ]);

  // Live PTP nanosecond offset ticker
  useEffect(() => {
    const timer = window.setInterval(() => {
      const now = new Date();
      setPtpSeries((prev) => {
        const nextOffset = gnssSpoofDrill
          ? Number((52 + Math.random() * 24).toFixed(1))
          : Number((9 + Math.random() * 7).toFixed(1));
        const nextCsac = gnssSpoofDrill
          ? Number((18 + Math.random() * 9).toFixed(1))
          : Number((6 + Math.random() * 3).toFixed(1));
        return [
          ...prev.slice(1),
          { timeZ: formatZuluTime(now), offsetNs: nextOffset, csacDriftNs: nextCsac },
        ];
      });
      if (gnssSpoofDrill) {
        setHoldoverSecondsElapsed((s) => s + 2);
      } else {
        setHoldoverSecondsElapsed(0);
      }
    }, 2000);
    return () => window.clearInterval(timer);
  }, [gnssSpoofDrill]);

  const activeProfile = INFOCON_PROFILES[infoconLevel];

  const handleCopy = (id: string, text: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(text);
    }
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1800);
  };

  // OpenStack Control-Plane Handlers
  const handleQuarantineOpenStackPort = (port: OpenStackPortEntry) => {
    const isQuarantined = port.status === 'QUARANTINED';
    setOsPorts((prev) =>
      prev.map((p) =>
        p.id === port.id
          ? {
              ...p,
              status: isQuarantined ? 'ACTIVE' : 'QUARANTINED',
              floatingIp: isQuarantined ? p.floatingIp : null,
              securityGroup: isQuarantined ? 'sg-secnum-edge-ingress' : 'sg-quarantine-vlan999',
            }
          : p
      )
    );
    const cli = isQuarantined
      ? `openstack port set --no-security-group --security-group sg-secnum-edge-ingress ${port.id}`
      : `openstack port set --no-security-group --security-group sg-quarantine-vlan999 ${port.id} && ${
          port.floatingIp ? `openstack floating ip unset --port ${port.floatingIp} && ` : ''
        }ovn-nbctl acl-add ls_${port.tenant} to-lport 2000 "outport == \\"${port.id}\\"" drop`;
    setLastOpenStackCli(cli);
    if (!isQuarantined && port.floatingIp && onQuarantineIp) {
      onQuarantineIp(port.floatingIp);
    }
  };

  const handleRevokeKeystoneCred = (cred: KeystoneCredentialEntry) => {
    setKeystoneCreds((prev) =>
      prev.map((c) => (c.id === cred.id ? { ...c, status: 'REVOKED', anomalyScore: 0 } : c))
    );
    setLastOpenStackCli(
      `openstack application credential delete ${cred.id} && openstack token revoke --audit-id ${cred.id}`
    );
    if (onQuarantineIp) {
      onQuarantineIp(cred.lastOriginIp);
    }
  };

  const handleRotateBarbicanHsm = () => {
    const nextEpoch = hsmKeyEpoch + 1;
    setHsmKeyEpoch(nextEpoch);
    setLastOpenStackCli(
      `openstack secret store --name "cinder-luks2-epoch-${nextEpoch}" --algorithm aes --bit-length 256 --mode xts --payload-content-type application/octet-stream && openstack volume type set --property luks_key_epoch=${nextEpoch} sovereign-encrypted`
    );
  };

  const handleIsolateIronicNode = (node: IronicNodeAttestation) => {
    const isIsolated = node.status === 'ISOLATED_VLAN_999';
    setIronicNodes((prev) =>
      prev.map((n) =>
        n.id === node.id
          ? {
              ...n,
              status: isIsolated ? 'ATTESTED' : 'ISOLATED_VLAN_999',
              vlan: isIsolated ? 'VLAN 312 (DMZ Compute)' : 'VLAN 999 (Quarantine)',
              pcr7State: isIsolated ? 'VERIFIED' : n.pcr7State,
              pcr0Observed: isIsolated ? n.pcr0Expected : n.pcr0Observed,
            }
          : n
      )
    );
    setLastOpenStackCli(
      isIsolated
        ? `openstack baremetal node maintenance unset ${node.hostname} && tpm2_pcrread sha256:0,7`
        : `openstack baremetal node maintenance set ${node.hostname} --reason "TPM2 PCR0/PCR7 drift — isolated to VLAN 999" && openstack server migrate --live-migration --block-migration ${node.hostname}`
    );
  };

  // CDS Filter Evaluation
  const probeMatches = useMemo(() => {
    const upper = dirtyWordProbe.toUpperCase();
    return DIRTY_WORDS.filter((w) => upper.includes(w));
  }, [dirtyWordProbe]);

  const handleCdsDecision = (id: string, decision: 'RELEASED' | 'QUARANTINED') => {
    setCdsQueue((prev) => prev.map((item) => (item.id === id ? { ...item, decision } : item)));
  };

  // Live Schema-Valid STIX 2.1 Bundle Compiler
  const stixBundle = useMemo(() => {
    const createdZ = formatZuluIso();
    const markingId = `marking-definition--aegiscore-${activeTlp.toLowerCase().replace(/[^a-z0-9]/g, '-')}`;
    const indicatorIp =
      latestAnalysis?.predictiveBehaviorModel.behavioralAnomalies[0]?.entity || '198.51.100.187';
    const highEvents = telemetryEvents
      .filter((e) => e.severity === 'critical' || e.severity === 'high' || e.action === 'BLOCK')
      .slice(0, 4);

    const objects: Record<string, unknown>[] = [
      {
        type: 'marking-definition',
        spec_version: '2.1',
        id: markingId,
        created: createdZ,
        definition_type: 'tlp',
        name: `${activeTlp} // ${activeMarking}`,
        definition: { tlp: activeTlp.replace('TLP:', '').toLowerCase() },
      },
      {
        type: 'identity',
        spec_version: '2.1',
        id: 'identity--aegiscore-sovereign-soc-0001',
        created: createdZ,
        modified: createdZ,
        name: 'AegisCore Sovereign Defense SOC',
        identity_class: 'organization',
        sectors: ['defense', 'government-national', 'communications'],
      },
      {
        type: 'indicator',
        spec_version: '2.1',
        id: `indicator--${(latestAnalysis?.incidentId || 'inc-8910').toLowerCase()}-001`,
        created: createdZ,
        modified: createdZ,
        name: latestAnalysis?.threatClassification || 'Coordinated C2 Beaconing & Perimeter Probe',
        description: `INFOCON ${infoconLevel} (${activeProfile.codeName}) verified threat indicator across ${firewalls.length} firewalls and ${edrSensors.length} EDR sensors.`,
        indicator_types: ['malicious-activity', 'anomalous-activity'],
        pattern: `[ipv4-addr:value = '${indicatorIp}']`,
        pattern_type: 'stix',
        valid_from: createdZ,
        confidence: Math.round(latestAnalysis?.confidenceScore || 94),
        object_marking_refs: [markingId],
      },
      ...(latestAnalysis?.mitreAttacks || []).slice(0, 3).map((m, idx) => ({
        type: 'attack-pattern',
        spec_version: '2.1',
        id: `attack-pattern--mitre-${m.techniqueId.toLowerCase().replace(/[^a-z0-9]/g, '-')}-${idx}`,
        created: createdZ,
        modified: createdZ,
        name: `${m.techniqueId} — ${m.techniqueName}`,
        description: m.description,
        external_references: [
          {
            source_name: 'mitre-attack',
            external_id: m.techniqueId,
          },
        ],
        object_marking_refs: [markingId],
      })),
      ...highEvents.map((ev, idx) => ({
        type: 'observed-data',
        spec_version: '2.1',
        id: `observed-data--${ev.id.toLowerCase().replace(/[^a-z0-9]/g, '-')}-${idx}`,
        created: createdZ,
        modified: createdZ,
        first_observed: createdZ,
        last_observed: createdZ,
        number_observed: 1,
        x_aegiscore_device: ev.device,
        x_aegiscore_platform: ev.platform,
        x_aegiscore_src_ip: ev.srcIp,
        x_aegiscore_action: ev.action,
        object_marking_refs: [markingId],
      })),
    ];

    return {
      type: 'bundle',
      id: `bundle--aegiscore-${(latestAnalysis?.incidentId || 'soc').toLowerCase()}-infocon${infoconLevel}`,
      spec_version: '2.1',
      x_nato_dtg: zuluClock.natoDtg,
      x_infocon_level: `INFOCON ${infoconLevel}`,
      x_classification: activeMarking,
      objects,
    };
  }, [
    activeTlp,
    activeMarking,
    latestAnalysis,
    telemetryEvents,
    infoconLevel,
    activeProfile.codeName,
    firewalls.length,
    edrSensors.length,
    zuluClock.natoDtg,
  ]);

  const stixJsonString = useMemo(() => JSON.stringify(stixBundle, null, 2), [stixBundle]);

  const handleDownloadStix = () => {
    const blob = new Blob([stixJsonString], { type: 'application/stix+json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-stix21-infocon${infoconLevel}-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handlePushTaxii = () => {
    const receipt: TaxiiReceipt = {
      id: `TAXII-202-${Math.floor(1000 + Math.random() * 8999)}`,
      timestampZ: zuluClock.zuluTime,
      collection: taxiiCollection,
      objectCount: stixBundle.objects.length,
      status:
        emconLevel === 3
          ? 'QUEUED (EMCON 3 Optical Diode Outbound Only)'
          : '202 ACCEPTED (ML-DSA-65 Signed)',
      digest: `sha256:${Math.random().toString(16).slice(2, 10)}...${Math.random().toString(16).slice(2, 6)}`,
    };
    setTaxiiReceipts((prev) => [receipt, ...prev.slice(0, 6)]);
  };

  const holdoverRemainingFormatted = useMemo(() => {
    const totalSec = Math.max(0, 72 * 3600 - holdoverSecondsElapsed);
    const hrs = Math.floor(totalSec / 3600);
    const mins = Math.floor((totalSec % 3600) / 60);
    const secs = totalSec % 60;
    return `${String(hrs).padStart(2, '0')}h ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
  }, [holdoverSecondsElapsed]);

  const selectedCds = cdsQueue.find((c) => c.id === selectedCdsId) || cdsQueue[0];
  const latestPtpPoint = ptpSeries[ptpSeries.length - 1];

  const subTabs: { id: DefenseSubTab; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    { id: 'infocon', label: 'INFOCON & ROE', icon: ShieldAlert },
    { id: 'openstack', label: 'OpenStack Control Plane', icon: Cloud },
    { id: 'timing', label: 'PTP Stratum-1 & GNSS', icon: Clock },
    { id: 'cds', label: 'CDS Optical Diode & TLP', icon: Lock },
    { id: 'emcon_stix', label: 'EMCON / TEMPEST & STIX 2.1', icon: Radio },
    { id: 'blackops_ops', label: 'Black Ops & Deception Radar', icon: EyeOff },
  ];

  const mappedBlackOpsPosture: BlackOpsEmconPosture =
    emconLevel === 3
      ? 'COVERT_SILENT_DROP'
      : emconLevel === 2
        ? 'HONEY_SINKHOLE'
        : emconLevel === 1
          ? 'DECEPTIVE_TARPIT'
          : 'ACTIVE_REJECT';

  return (
    <div className="space-y-6">
      {/* Unified Defense Command Header */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
              <span className={`font-bold ${activeProfile.colorText}`}>
                INFOCON {infoconLevel} ({activeProfile.codeName})
              </span>
              <span className="text-slate-600">·</span>
              <span className="text-cyan-300 tabular-nums">{zuluClock.natoDtg}</span>
              <span className="text-slate-600">·</span>
              <span className="text-slate-300">{activeMarking}</span>
              <span className="text-slate-600">·</span>
              <span className={gnssSpoofDrill ? 'text-amber-300 font-semibold' : 'text-emerald-300'}>
                {gnssSpoofDrill ? 'CSAC HOLDOVER ACTIVE' : 'PTP STRATUM-1 LOCKED'}
              </span>
            </div>
            <h1 className="text-xl font-bold text-slate-100 tracking-tight">
              Military Defense Command &amp; Sovereign OpenStack Control Plane
            </h1>
            <p className="text-xs text-slate-400 max-w-3xl">
              NATO/DoD INFOCON posture enforcement, OpenStack Neutron/OVN &amp; Barbican HSM SOAR hooks,
              IEEE 1588v2 PTP Stratum-1 timing assurance, Cross-Domain Optical Diode guard, EMCON/TEMPEST
              compliance, and live STIX 2.1 / TAXII 2.1 coalition intelligence exchange.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {onNavigateTab && (
              <button
                type="button"
                onClick={() => onNavigateTab('architecture')}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-xs font-mono text-cyan-300 transition-colors cursor-pointer"
              >
                <Cloud className="w-3.5 h-3.5" />
                <span>OpenStack Sovereign Cloud Telemetry</span>
              </button>
            )}
            <button
              type="button"
              onClick={onExecuteSoarRemediation}
              disabled={isSoarExecuting}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold text-xs transition-colors disabled:opacity-50 cursor-pointer"
            >
              <Zap className="w-3.5 h-3.5" />
              <span>{isSoarExecuting ? 'Enforcing ROE...' : 'Enforce Active INFOCON ROE'}</span>
            </button>
          </div>
        </div>

        {/* KPI Strip (Tabular Numerals, Single Elevation) */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mt-5 pt-4 border-t border-slate-800/80">
          <div className="bg-slate-950/60 border border-slate-800/90 rounded-lg p-3">
            <div className="text-[11px] font-mono text-slate-400 uppercase">Synchronized Zulu</div>
            <div className="text-lg font-mono font-bold text-cyan-300 tabular-nums mt-0.5">
              {zuluClock.zuluTime}
            </div>
            <div className="text-[11px] font-mono text-slate-500 mt-0.5 tabular-nums">
              Offset ±{latestPtpPoint?.offsetNs ?? 11.2} ns · IEEE 1588v2
            </div>
          </div>

          <div className="bg-slate-950/60 border border-slate-800/90 rounded-lg p-3">
            <div className="text-[11px] font-mono text-slate-400 uppercase">OpenStack Enclaves</div>
            <div className="text-lg font-mono font-bold text-slate-100 tabular-nums mt-0.5">
              3 Active · {osPorts.filter((p) => p.status === 'QUARANTINED').length} Isolated
            </div>
            <div className="text-[11px] font-mono text-slate-500 mt-0.5">
              OVH SecNumCloud · OTC C5 · Air-Gap
            </div>
          </div>

          <div className="bg-slate-950/60 border border-slate-800/90 rounded-lg p-3">
            <div className="text-[11px] font-mono text-slate-400 uppercase">Optical Diode CDS</div>
            <div className="text-lg font-mono font-bold text-slate-100 tabular-nums mt-0.5">
              {cdsQueue.filter((c) => c.decision === 'PENDING').length} Pending ·{' '}
              {cdsQueue.filter((c) => c.decision === 'QUARANTINED').length} Blocked
            </div>
            <div className="text-[11px] font-mono text-slate-500 mt-0.5">
              {activeTlp} · ML-DSA-65 Enforced
            </div>
          </div>

          <div className="bg-slate-950/60 border border-slate-800/90 rounded-lg p-3">
            <div className="text-[11px] font-mono text-slate-400 uppercase">EMCON / TEMPEST</div>
            <div className="text-lg font-mono font-bold text-amber-300 tabular-nums mt-0.5">
              EMCON {emconLevel} · SDIP-27 Pass
            </div>
            <div className="text-[11px] font-mono text-slate-500 mt-0.5 tabular-nums">
              STIX 2.1 Bundle: {stixBundle.objects.length} Objects Ready
            </div>
          </div>
        </div>
      </div>

      {/* Sub-Navigation Bar */}
      <div className="flex flex-wrap items-center gap-1.5 bg-slate-900/70 border border-slate-800 rounded-xl p-1.5">
        {subTabs.map((tab) => {
          const Icon = tab.icon;
          const active = activeSubTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveSubTab(tab.id)}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                active
                  ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent hover:bg-slate-800/60'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* TAB 1: INFOCON & ROE POSTURE */}
      {activeSubTab === 'infocon' && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
          <div className="xl:col-span-2 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  Global INFOCON Readiness Posture (INFOCON 5 → 1)
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Synchronized with SOC Top Bar. Escalating to INFOCON 2 or 1 automatically locks
                  Autonomous Zero-Touch SOAR containment across firewalls and OpenStack OVN.
                </p>
              </div>
              <button
                type="button"
                onClick={onToggleAutonomousMode}
                className={`px-3 py-1.5 rounded-lg border text-xs font-mono transition-colors shrink-0 cursor-pointer ${
                  isAutonomousMode
                    ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                    : 'bg-slate-950 border-slate-700 text-slate-300'
                }`}
              >
                Autonomous SOAR: {isAutonomousMode ? 'ENGAGED' : 'MANUAL'}
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-5 gap-2.5">
              {([5, 4, 3, 2, 1] as InfoconLevel[]).map((lvl) => {
                const prof = INFOCON_PROFILES[lvl];
                const isSelected = infoconLevel === lvl;
                return (
                  <button
                    key={lvl}
                    type="button"
                    onClick={() => onChangeInfoconLevel(lvl)}
                    className={`p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                      isSelected
                        ? `${prof.colorBg} ${prof.colorBorder}`
                        : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className={`text-sm font-mono font-bold tabular-nums ${prof.colorText}`}>
                      INFOCON {lvl}
                    </div>
                    <div className="text-[11px] font-mono text-slate-300 mt-0.5">
                      {prof.codeName}
                    </div>
                    <div className="text-[11px] text-slate-500 mt-1 leading-snug">
                      {prof.label}
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Active ROE Matrix */}
            <div className="border-t border-slate-800 pt-4 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono uppercase tracking-wider text-slate-400">
                  Active Rules of Engagement (ROE) — INFOCON {infoconLevel}
                </span>
                <span className={`text-xs font-mono font-semibold ${activeProfile.colorText}`}>
                  {activeProfile.label}
                </span>
              </div>
              <p className="text-xs text-slate-300 bg-slate-950/60 border border-slate-800 rounded-lg p-3">
                {activeProfile.roeSummary}
              </p>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-3">
                  <div className="text-[11px] font-mono text-slate-400">PERIMETER FIREWALLS &amp; eBPF</div>
                  <div className="text-slate-200 mt-1">{activeProfile.firewallPosture}</div>
                </div>
                <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-3">
                  <div className="text-[11px] font-mono text-slate-400">PQC CRYPTO &amp; REKEY CADENCE</div>
                  <div className="text-slate-200 mt-1">{activeProfile.pqcRekeyInterval}</div>
                </div>
                <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-3">
                  <div className="text-[11px] font-mono text-slate-400">OPENSTACK NEUTRON / KEYSTONE</div>
                  <div className="text-slate-200 mt-1">{activeProfile.openstackPolicy}</div>
                </div>
                <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-3">
                  <div className="text-[11px] font-mono text-slate-400">SOAR CONTAINMENT AUTHORITY</div>
                  <div className="text-slate-200 mt-1">{activeProfile.soarAuthority}</div>
                </div>
              </div>
            </div>
          </div>

          {/* Right Column: Readiness Enforcement Checklist */}
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
            <h3 className="text-sm font-semibold text-slate-100">
              Synchronized Defense Controls
            </h3>
            <div className="space-y-2.5 text-xs">
              {[
                {
                  label: 'OpenBSD PF / Linux XDP Fleet',
                  value: `${firewalls.length} nodes · ${infoconLevel <= 2 ? 'ALLOWLIST LOCK' : 'STATEFUL GUARD'}`,
                  ok: true,
                },
                {
                  label: 'EDR / XDR Kernel Sensors',
                  value: `${edrSensors.length} sensors · ${edrSensors.filter((e) => e.status === 'quarantined').length} isolated`,
                  ok: true,
                },
                {
                  label: 'OpenStack Neutron OVN ACLs',
                  value: `${osPorts.filter((p) => p.status === 'QUARANTINED').length}/${osPorts.length} ports quarantined`,
                  ok: true,
                },
                {
                  label: 'Barbican HSM FIPS 140-3 L3',
                  value: `Epoch v${hsmKeyEpoch} · Swift WORM ${swiftWormLocked ? 'LOCKED' : 'OPEN'}`,
                  ok: swiftWormLocked,
                },
                {
                  label: 'PTP Stratum-1 Timing Plane',
                  value: gnssSpoofDrill ? 'CSAC Holdover Engaged' : 'Galileo PRS + GPS M-Code Lock',
                  ok: !gnssSpoofDrill,
                },
                {
                  label: 'Ironic Bare-Metal TPM 2.0',
                  value: `${ironicNodes.filter((n) => n.pcr7State === 'DRIFT_DETECTED').length} PCR7 drift alert(s)`,
                  ok: ironicNodes.every((n) => n.pcr7State === 'VERIFIED'),
                },
              ].map((row) => (
                <div
                  key={row.label}
                  className="flex items-center justify-between gap-3 p-2.5 rounded-lg bg-slate-950/60 border border-slate-800/90"
                >
                  <span className="text-slate-300 font-medium">{row.label}</span>
                  <span
                    className={`font-mono text-[11px] text-right ${
                      row.ok ? 'text-emerald-300' : 'text-amber-300'
                    }`}
                  >
                    {row.value}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: OPENSTACK SOVEREIGN CONTROL-PLANE SECURITY & SOAR HOOKS */}
      {activeSubTab === 'openstack' && (
        <div className="space-y-6">
          {/* Last Executed CLI Command Strip */}
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-[11px] font-mono uppercase text-cyan-400">
                Verified OpenStack / OVN Control-Plane CLI Audit Command
              </div>
              <code className="block text-xs font-mono text-slate-200 mt-1 break-all">
                {lastOpenStackCli}
              </code>
            </div>
            <button
              type="button"
              onClick={() => handleCopy('os-cli', lastOpenStackCli)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 shrink-0 cursor-pointer"
            >
              {copiedId === 'os-cli' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span className="text-emerald-300">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy CLI</span>
                </>
              )}
            </button>
          </div>

          {/* Section A: Neutron + OVN / FWaaS v2 */}
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Network className="w-4 h-4 text-cyan-400" />
                <h2 className="text-sm font-semibold text-slate-100">
                  Neutron + OVN / FWaaS v2 — Security Group Quarantine &amp; Floating-IP Revocation
                </h2>
              </div>
              <span className="text-[11px] font-mono text-slate-400">
                OVHcloud SecNumCloud · Open Telekom Cloud · Air-Gapped Enclave
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                  <tr>
                    <th className="py-2 pr-3">Port / Instance</th>
                    <th className="py-2 pr-3">Sovereign Provider</th>
                    <th className="py-2 pr-3">Fixed / Floating IP</th>
                    <th className="py-2 pr-3">Active Security Group</th>
                    <th className="py-2 pr-3">State</th>
                    <th className="py-2 text-right">OVN SOAR Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 font-mono">
                  {osPorts.map((port) => (
                    <tr key={port.id} className="hover:bg-slate-800/30">
                      <td className="py-2.5 pr-3">
                        <div className="text-slate-100 font-semibold">{port.instanceName}</div>
                        <div className="text-[11px] text-slate-500">{port.id} · {port.tenant}</div>
                      </td>
                      <td className="py-2.5 pr-3 text-slate-300 font-sans">{port.provider}</td>
                      <td className="py-2.5 pr-3 tabular-nums text-slate-300">
                        {port.fixedIp}
                        <span className="text-slate-500"> · </span>
                        <span className={port.floatingIp ? 'text-cyan-300' : 'text-slate-500'}>
                          {port.floatingIp || 'No Floating IP'}
                        </span>
                      </td>
                      <td className="py-2.5 pr-3 text-slate-300">{port.securityGroup}</td>
                      <td className="py-2.5 pr-3">
                        <span
                          className={
                            port.status === 'QUARANTINED'
                              ? 'text-rose-300 font-semibold'
                              : 'text-emerald-300'
                          }
                        >
                          {port.status}
                        </span>
                      </td>
                      <td className="py-2.5 text-right">
                        <button
                          type="button"
                          onClick={() => handleQuarantineOpenStackPort(port)}
                          className={`px-2.5 py-1 rounded-md border text-[11px] transition-colors cursor-pointer ${
                            port.status === 'QUARANTINED'
                              ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/20'
                              : 'bg-rose-500/10 border-rose-500/40 text-rose-300 hover:bg-rose-500/20'
                          }`}
                        >
                          {port.status === 'QUARANTINED'
                            ? 'Restore OVN Port'
                            : 'Quarantine & Revoke FIP'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Section B & C Grid: Keystone+Barbican & Ironic+Nova TPM */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            {/* Keystone & Barbican HSM */}
            <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-amber-400" />
                  <h3 className="text-sm font-semibold text-slate-100">
                    Keystone Identity &amp; Barbican FIPS 140-3 HSM
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={handleRotateBarbicanHsm}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/40 text-[11px] font-mono text-amber-200 cursor-pointer"
                >
                  <RefreshCw className="w-3 h-3" />
                  <span>Rotate LUKS2 Key (v{hsmKeyEpoch})</span>
                </button>
              </div>

              <div className="space-y-2.5">
                {keystoneCreds.map((cred) => (
                  <div
                    key={cred.id}
                    className="p-3 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-xs font-mono">
                        <span className="text-slate-100 font-semibold truncate">{cred.name}</span>
                        <span
                          className={
                            cred.status === 'ANOMALOUS'
                              ? 'text-rose-300 font-semibold'
                              : cred.status === 'REVOKED'
                              ? 'text-slate-500'
                              : 'text-emerald-300'
                          }
                        >
                          {cred.status}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5 tabular-nums">
                        {cred.project} · Origin {cred.lastOriginIp} · Anomaly {cred.anomalyScore}/100
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={cred.status === 'REVOKED'}
                      onClick={() => handleRevokeKeystoneCred(cred)}
                      className="px-2.5 py-1 rounded-md bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/40 text-[11px] font-mono text-rose-300 disabled:opacity-40 shrink-0 cursor-pointer"
                    >
                      {cred.status === 'REVOKED' ? 'Revoked' : 'Revoke App Cred'}
                    </button>
                  </div>
                ))}
              </div>

              <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-xs">
                <span className="text-slate-400 font-mono">
                  Swift Object WORM Compliance Lock (Forensic Audit Bucket)
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setSwiftWormLocked((prev) => !prev);
                    setLastOpenStackCli(
                      'openstack container set --property X-Container-Meta-Worm-Retention=7y aegiscore-forensic-evidence'
                    );
                  }}
                  className={`px-2.5 py-1 rounded-md border text-[11px] font-mono cursor-pointer ${
                    swiftWormLocked
                      ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-300'
                      : 'bg-amber-500/10 border-amber-500/40 text-amber-300'
                  }`}
                >
                  {swiftWormLocked ? 'WORM LOCKED (7y)' : 'UNLOCKED'}
                </button>
              </div>
            </div>

            {/* Ironic Bare-Metal + Nova TPM 2.0 Attestation */}
            <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
              <div className="flex items-center gap-2">
                <Cpu className="w-4 h-4 text-emerald-400" />
                <h3 className="text-sm font-semibold text-slate-100">
                  Ironic Bare-Metal &amp; Nova TPM 2.0 Measured Boot Attestation
                </h3>
              </div>

              <div className="space-y-2.5">
                {ironicNodes.map((node) => (
                  <div
                    key={node.id}
                    className="p-3 rounded-lg bg-slate-950/60 border border-slate-800 space-y-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="text-xs font-mono font-semibold text-slate-100">
                          {node.hostname}
                        </div>
                        <div className="text-[11px] text-slate-400">
                          {node.enclave} · {node.vlan}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleIsolateIronicNode(node)}
                        className={`px-2.5 py-1 rounded-md border text-[11px] font-mono cursor-pointer ${
                          node.status === 'ISOLATED_VLAN_999'
                            ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-300'
                            : node.pcr7State === 'DRIFT_DETECTED'
                            ? 'bg-rose-500/15 border-rose-500/50 text-rose-200'
                            : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-amber-500/50'
                        }`}
                      >
                        {node.status === 'ISOLATED_VLAN_999'
                          ? 'Re-Attest & Restore'
                          : 'Isolate to VLAN 999'}
                      </button>
                    </div>
                    <div className="grid grid-cols-2 gap-2 text-[11px] font-mono pt-1.5 border-t border-slate-800/70">
                      <div className="text-slate-400">
                        PCR0: <span className="text-slate-200">{node.pcr0Observed}</span>
                      </div>
                      <div className="text-right">
                        PCR7:{' '}
                        <span
                          className={
                            node.pcr7State === 'VERIFIED'
                              ? 'text-emerald-300'
                              : 'text-rose-300 font-semibold'
                          }
                        >
                          {node.pcr7State}
                        </span>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: PRECISION TIMING & GNSS HOLDOVER WATCH */}
      {activeSubTab === 'timing' && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
          <div className="xl:col-span-2 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">
                  IEEE 1588v2 PTP Stratum-1 Offset &amp; Rubidium CSAC Holdover Telemetry
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Sub-microsecond forensic log timestamping synchronized to UTC(k) / Zulu Time for
                  judicial admissibility and distributed XDP packet correlation.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setGnssSpoofDrill((prev) => !prev)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-mono shrink-0 cursor-pointer ${
                  gnssSpoofDrill
                    ? 'bg-rose-500/15 border-rose-500/50 text-rose-200'
                    : 'bg-amber-500/10 border-amber-500/40 text-amber-200 hover:bg-amber-500/20'
                }`}
              >
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>
                  {gnssSpoofDrill ? 'Clear GNSS Jamming Drill' : 'Simulate GNSS Spoofing / Jamming'}
                </span>
              </button>
            </div>

            {gnssSpoofDrill && (
              <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/40 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                <div className="text-amber-200 font-medium">
                  ANTI-SPOOF ENGAGED: Galileo PRS / GPS M-Code carrier anomaly rejected. Grandmaster
                  switched cleanly to local Rubidium CSAC Oscillator.
                </div>
                <span className="font-mono text-amber-300 tabular-nums shrink-0">
                  Holdover Autonomy: {holdoverRemainingFormatted}
                </span>
              </div>
            )}

            <div className="h-[250px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={ptpSeries} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="timeZ" stroke="#64748b" tick={{ fontSize: 10 }} />
                  <YAxis
                    stroke="#64748b"
                    tick={{ fontSize: 10 }}
                    domain={[0, 110]}
                    unit="ns"
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      fontSize: '11px',
                    }}
                  />
                  <ReferenceLine
                    y={100}
                    stroke="#f43f5e"
                    strokeDasharray="4 4"
                    label={{ value: 'Max 100ns Forensic SLA', fill: '#fda4af', fontSize: 10 }}
                  />
                  <Area
                    type="monotone"
                    dataKey="offsetNs"
                    name="PTP Grandmaster Offset (ns)"
                    stroke={gnssSpoofDrill ? '#f59e0b' : '#22d3ee'}
                    fill={gnssSpoofDrill ? '#f59e0b' : '#22d3ee'}
                    fillOpacity={0.18}
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="csacDriftNs"
                    name="Rubidium CSAC Reference (ns)"
                    stroke="#10b981"
                    fill="#10b981"
                    fillOpacity={0.1}
                    strokeWidth={1.5}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Time Sources Panel */}
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
            <h3 className="text-sm font-semibold text-slate-100">
              Authoritative Timing References
            </h3>
            <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800 font-mono space-y-1">
              <div className="text-[11px] text-slate-400">NATO ACP-121 DTG</div>
              <div className="text-base font-bold text-cyan-300 tabular-nums">
                {zuluClock.natoDtg}
              </div>
              <div className="text-[11px] text-slate-500 tabular-nums">{zuluClock.isoZulu}</div>
            </div>

            <div className="space-y-2.5 text-xs">
              {[
                {
                  name: 'Galileo PRS (E1A / E6A)',
                  role: 'Primary Encrypted GNSS',
                  status: gnssSpoofDrill ? 'JAMMING DETECTED — MUTED' : 'LOCKED (11 SV)',
                  healthy: !gnssSpoofDrill,
                },
                {
                  name: 'GPS M-Code (L1M / L2M)',
                  role: 'Secondary Military GNSS',
                  status: gnssSpoofDrill ? 'SPOOF REJECTED' : 'LOCKED (9 SV)',
                  healthy: !gnssSpoofDrill,
                },
                {
                  name: 'White Rabbit Dark Fiber PTP',
                  role: 'Terrestrial Sub-ns Backbone',
                  status: 'ACTIVE (±1.4 ns)',
                  healthy: true,
                },
                {
                  name: 'Rubidium CSAC Oscillator',
                  role: '72h Autonomous Holdover',
                  status: gnssSpoofDrill ? 'PRIMARY MASTER ACTIVE' : 'DISCIPLINED STANDBY',
                  healthy: true,
                },
              ].map((src) => (
                <div
                  key={src.name}
                  className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-slate-200">{src.name}</span>
                    <span
                      className={`font-mono text-[11px] ${
                        src.healthy ? 'text-emerald-300' : 'text-rose-300 font-semibold'
                      }`}
                    >
                      {src.status}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">{src.role}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: CLASSIFICATION & CROSS-DOMAIN OPTICAL DIODE GUARD */}
      {activeSubTab === 'cds' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Classification & TLP Marking Selector */}
            <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
              <h2 className="text-sm font-semibold text-slate-100">
                Active Security Classification &amp; TLP Marking Enforcement
              </h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1.5">
                    CLASSIFICATION LABEL
                  </label>
                  <select
                    value={activeMarking}
                    onChange={(e) => setActiveMarking(e.target.value as ClassificationMarking)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="UNCLASSIFIED">UNCLASSIFIED</option>
                    <option value="DIFFUSION RESTREINTE">DIFFUSION RESTREINTE (FR)</option>
                    <option value="NATO RESTRICTED">NATO RESTRICTED</option>
                    <option value="NATO SECRET">NATO SECRET</option>
                    <option value="EU SECRET">EU SECRET</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1.5">
                    FIRST TLP v2.0 HANDLING
                  </label>
                  <select
                    value={activeTlp}
                    onChange={(e) => setActiveTlp(e.target.value as TlpLevel)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="TLP:CLEAR">TLP:CLEAR</option>
                    <option value="TLP:GREEN">TLP:GREEN</option>
                    <option value="TLP:AMBER">TLP:AMBER</option>
                    <option value="TLP:AMBER+STRICT">TLP:AMBER+STRICT</option>
                    <option value="TLP:RED">TLP:RED</option>
                  </select>
                </div>
              </div>

              {/* Live Dirty-Word & Sanitization Tester */}
              <div className="pt-3 border-t border-slate-800 space-y-2">
                <label className="block text-[11px] font-mono text-slate-400">
                  INTERACTIVE CDS DIRTY-WORD &amp; CLASSIFICATION FILTER TESTER
                </label>
                <textarea
                  rows={2}
                  value={dirtyWordProbe}
                  onChange={(e) => setDirtyWordProbe(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                />
                <div className="flex items-center justify-between text-xs font-mono">
                  {probeMatches.length > 0 ? (
                    <span className="text-rose-300 flex items-center gap-1.5">
                      <XCircle className="w-3.5 h-3.5" />
                      BLOCKED BY DIODE GUARD — Restricted tokens detected: {probeMatches.join(', ')}
                    </span>
                  ) : (
                    <span className="text-emerald-300 flex items-center gap-1.5">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      CLEAN — Eligible for unidirectional optical transfer
                    </span>
                  )}
                </div>
              </div>
            </div>

            {/* Selected Payload Sanitization Inspector */}
            <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <Eye className="w-4 h-4 text-cyan-400" />
                  <span>Diode Inspection Report — {selectedCds.id}</span>
                </h3>
                <span className="text-[11px] font-mono text-slate-400">{selectedCds.timestampZ}</span>
              </div>

              <div className="grid grid-cols-2 gap-2.5 text-xs font-mono">
                <div className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800">
                  <div className="text-[10px] text-slate-500">SOURCE → DEST</div>
                  <div className="text-slate-200 mt-0.5">
                    {selectedCds.sourceDomain} → {selectedCds.destDomain}
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800">
                  <div className="text-[10px] text-slate-500">LABEL / TLP</div>
                  <div className="text-cyan-300 mt-0.5">
                    {selectedCds.marking} · {selectedCds.tlp}
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800">
                  <div className="text-[10px] text-slate-500">SCHEMA &amp; ML-DSA-65</div>
                  <div
                    className={`mt-0.5 ${
                      selectedCds.schemaValid ? 'text-emerald-300' : 'text-rose-300'
                    }`}
                  >
                    {selectedCds.schemaValid ? 'SCHEMA VALID' : 'SCHEMA REJECTED'} ·{' '}
                    {selectedCds.mlDsaSignature}
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800">
                  <div className="text-[10px] text-slate-500">DIRTY-WORD HITS</div>
                  <div
                    className={`mt-0.5 ${
                      selectedCds.dirtyWordHits.length > 0 ? 'text-rose-300' : 'text-emerald-300'
                    }`}
                  >
                    {selectedCds.dirtyWordHits.length > 0
                      ? selectedCds.dirtyWordHits.join(', ')
                      : '0 Violations'}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Transfer Queue Table */}
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
            <h3 className="text-sm font-semibold text-slate-100 mb-3">
              Unidirectional Optical Diode Transfer Queue
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                  <tr>
                    <th className="py-2 pr-3">Transfer ID / Zulu</th>
                    <th className="py-2 pr-3">Payload</th>
                    <th className="py-2 pr-3">Marking / TLP</th>
                    <th className="py-2 pr-3">Inspection</th>
                    <th className="py-2 pr-3">Decision</th>
                    <th className="py-2 text-right">Guard Controls</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 font-mono">
                  {cdsQueue.map((item) => (
                    <tr
                      key={item.id}
                      onClick={() => setSelectedCdsId(item.id)}
                      className={`cursor-pointer transition-colors ${
                        selectedCdsId === item.id ? 'bg-slate-800/50' : 'hover:bg-slate-800/30'
                      }`}
                    >
                      <td className="py-2.5 pr-3">
                        <div className="text-slate-100 font-semibold">{item.id}</div>
                        <div className="text-[11px] text-slate-500">{item.timestampZ}</div>
                      </td>
                      <td className="py-2.5 pr-3 text-slate-200">{item.payloadName}</td>
                      <td className="py-2.5 pr-3 text-cyan-300">
                        {item.marking} · {item.tlp}
                      </td>
                      <td className="py-2.5 pr-3">
                        {item.dirtyWordHits.length > 0 || !item.schemaValid ? (
                          <span className="text-rose-300">
                            {item.dirtyWordHits.length} Hits · Blocked
                          </span>
                        ) : (
                          <span className="text-emerald-300">Clean · Signed</span>
                        )}
                      </td>
                      <td className="py-2.5 pr-3">
                        <span
                          className={
                            item.decision === 'RELEASED'
                              ? 'text-emerald-300'
                              : item.decision === 'QUARANTINED'
                              ? 'text-rose-300'
                              : 'text-amber-300'
                          }
                        >
                          {item.decision}
                        </span>
                      </td>
                      <td className="py-2.5 text-right space-x-1.5">
                        <button
                          type="button"
                          disabled={item.dirtyWordHits.length > 0 || !item.schemaValid}
                          onClick={(e) => {
                            e.stopPropagation();
                            handleCdsDecision(item.id, 'RELEASED');
                          }}
                          className="px-2 py-1 rounded bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/40 text-[11px] text-emerald-300 disabled:opacity-35 cursor-pointer"
                        >
                          Approve
                        </button>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleCdsDecision(item.id, 'QUARANTINED');
                          }}
                          className="px-2 py-1 rounded bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/40 text-[11px] text-rose-300 cursor-pointer"
                        >
                          Quarantine
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: EMCON / TEMPEST & STIX 2.1 / TAXII 2.1 EXCHANGE */}
      {activeSubTab === 'emcon_stix' && (
        <div className="space-y-6">
          {/* EMCON & TEMPEST Row */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <WifiOff className="w-4 h-4 text-amber-400" />
                  <h2 className="text-sm font-semibold text-slate-100">
                    EMCON Emission Control Posture
                  </h2>
                </div>
                <span className="text-xs font-mono text-amber-300 font-semibold">
                  EMCON {emconLevel} ACTIVE
                </span>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                {(
                  [
                    { lvl: 0 as EmconLevel, name: 'EMCON 0', desc: 'Unrestricted RF/SATCOM' },
                    { lvl: 1 as EmconLevel, name: 'EMCON 1', desc: 'Essential Encrypted Links' },
                    { lvl: 2 as EmconLevel, name: 'EMCON 2', desc: 'Passive RX Only (No Beacons)' },
                    { lvl: 3 as EmconLevel, name: 'EMCON 3', desc: 'Full Silence · Optical Diode' },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.lvl}
                    type="button"
                    onClick={() => setEmconLevel(opt.lvl)}
                    className={`p-2.5 rounded-lg border text-left transition-colors cursor-pointer ${
                      emconLevel === opt.lvl
                        ? 'bg-amber-500/15 border-amber-500/50 text-amber-200'
                        : 'bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <div className="text-xs font-mono font-bold">{opt.name}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5 leading-snug">{opt.desc}</div>
                  </button>
                ))}
              </div>

              <div className="grid grid-cols-2 gap-2.5 text-xs font-mono pt-2 border-t border-slate-800">
                <div className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800">
                  <span className="text-slate-500 block text-[10px]">LEO/MEO SATCOM TX</span>
                  <span className={emconLevel >= 2 ? 'text-rose-300' : 'text-emerald-300'}>
                    {emconLevel >= 2 ? 'MUTED (RX PASSIVE)' : 'ENCRYPTED ML-KEM-1024'}
                  </span>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800">
                  <span className="text-slate-500 block text-[10px]">OUTBOUND TAXII / TELEMETRY</span>
                  <span className={emconLevel === 3 ? 'text-amber-300' : 'text-cyan-300'}>
                    {emconLevel === 3 ? 'OPTICAL DIODE QUEUE ONLY' : 'LIVE TLS 1.3 + PQC'}
                  </span>
                </div>
              </div>
            </div>

            {/* NATO SDIP-27 TEMPEST Table */}
            <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-3">
              <div className="flex items-center gap-2">
                <Shield className="w-4 h-4 text-emerald-400" />
                <h2 className="text-sm font-semibold text-slate-100">
                  NATO SDIP-27 / TEMPEST Shielding Compliance Matrix
                </h2>
              </div>
              <div className="space-y-2.5 text-xs">
                {TEMPEST_RACKS.map((r) => (
                  <div
                    key={r.rackId}
                    className="p-3 rounded-lg bg-slate-950/60 border border-slate-800 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2 font-mono">
                      <span className="text-slate-100 font-semibold">
                        {r.rackId} · {r.zone}
                      </span>
                      <span className="text-emerald-300 tabular-nums">
                        -{r.attenuationDb} dB ({r.status})
                      </span>
                    </div>
                    <div className="text-slate-400">{r.workload}</div>
                    <div className="text-[11px] font-mono text-slate-500">
                      Red/Black Separation: {r.redBlackSeparation}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* STIX 2.1 / TAXII 2.1 Exchange */}
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <FileJson className="w-4 h-4 text-cyan-400" />
                  <span>Live STIX 2.1 Threat-Intel Bundle &amp; TAXII 2.1 Coalition Push</span>
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Compiled live from active behavioral analysis, MITRE ATT&amp;CK mappings, and
                  recent blocked telemetry — stamped in UTC/Zulu with {activeTlp} marking.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={taxiiCollection}
                  onChange={(e) => setTaxiiCollection(e.target.value)}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  <option value="NATO NCIRC · /collections/nato-cti-2.1/">NATO NCIRC (TAXII 2.1)</option>
                  <option value="CERT-EU · /collections/eu-sovereign-ioc/">CERT-EU (TAXII 2.1)</option>
                  <option value="ANSSI CTI Hub · /collections/fr-oiv-ose/">ANSSI CTI Hub (FR)</option>
                  <option value="CISA AIS · /collections/ais-stix21/">CISA AIS (US)</option>
                </select>
                <button
                  type="button"
                  onClick={() => handleCopy('stix-json', stixJsonString)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 cursor-pointer"
                >
                  {copiedId === 'stix-json' ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      <span className="text-emerald-300">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy STIX 2.1</span>
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={handleDownloadStix}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download JSON</span>
                </button>
                <button
                  type="button"
                  onClick={handlePushTaxii}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold text-xs cursor-pointer"
                >
                  <Send className="w-3.5 h-3.5" />
                  <span>Push via TAXII 2.1</span>
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
              <pre className="xl:col-span-2 p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-cyan-200/90 overflow-x-auto max-h-[300px] overflow-y-auto leading-relaxed">
                {stixJsonString}
              </pre>
              <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-3.5 space-y-2.5">
                <div className="flex items-center gap-1.5 text-xs font-mono text-slate-300 font-semibold">
                  <Activity className="w-3.5 h-3.5 text-cyan-400" />
                  <span>TAXII 2.1 Transmission Log</span>
                </div>
                <div className="space-y-2 max-h-[250px] overflow-y-auto">
                  {taxiiReceipts.map((r) => (
                    <div
                      key={r.id}
                      className="p-2.5 rounded bg-slate-900 border border-slate-800 text-[11px] font-mono space-y-0.5"
                    >
                      <div className="flex items-center justify-between text-slate-200">
                        <span className="font-semibold">{r.id}</span>
                        <span className="text-cyan-300 tabular-nums">{r.timestampZ}</span>
                      </div>
                      <div className="text-slate-400 truncate">{r.collection}</div>
                      <div className="text-emerald-300">{r.status}</div>
                      <div className="text-slate-500">
                        {r.objectCount} SDOs · {r.digest}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 6: BLACK OPS COVERT OPERATIONS, DECEPTION MESH & EMCON VISUAL DECK */}
      {activeSubTab === 'blackops_ops' && (
        <div className="space-y-6">
          <div className="bg-slate-900/75 border border-emerald-900/60 rounded-xl p-5 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-emerald-400">
                  <EyeOff className="w-4 h-4 shrink-0" />
                  <span className="font-bold">BLACK OPS · COVERT DEFENSE &amp; MITRE ENGAGE COMMAND</span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className="text-slate-400">
                    INFOCON {infoconLevel} ({activeProfile.codeName}) · EMCON {emconLevel}
                  </span>
                </div>
                <h2 className="text-base font-bold text-slate-100">
                  Tactical Covert Operations Radar, Shadow-Sinkhole &amp; Zero-Leakage EMCON Control
                </h2>
                <p className="text-xs text-slate-400 max-w-3xl">
                  Directly coupled to active INFOCON readiness and EMCON emission levels. Switch emission control
                  below to transition perimeter firebreaks seamlessly between Silent Drop, Honey-Sinkhole (198.18.0.66),
                  and Viscous TCP Window-Zero Tarpit while maintaining SHA-256 WORM PCAP chain of custody.
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] shrink-0">
                {(
                  [
                    { lvl: 3 as EmconLevel, label: 'EMCON 3 · Silent Drop' },
                    { lvl: 2 as EmconLevel, label: 'EMCON 2 · Sinkhole' },
                    { lvl: 1 as EmconLevel, label: 'EMCON 1 · TCP Tarpit' },
                    { lvl: 0 as EmconLevel, label: 'EMCON 0 · Active Reject' },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.lvl}
                    type="button"
                    onClick={() => setEmconLevel(opt.lvl)}
                    className={`px-2.5 py-1.5 rounded-lg border whitespace-nowrap cursor-pointer transition-colors ${
                      emconLevel === opt.lvl
                        ? 'bg-emerald-950/90 border-emerald-500/70 text-emerald-200 font-semibold'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>

            <BlackOpsTacticalVisualEngine
              emconPosture={mappedBlackOpsPosture}
              sinkholedEntries={telemetryEvents
                .filter((e) => e.action === 'BLOCK' || e.severity === 'critical')
                .slice(0, 6)
                .map((ev) => ({
                  id: ev.id,
                  indicator: ev.srcIp,
                  asn: ev.platform.toUpperCase(),
                  severity: ev.severity,
                  sinkholeIp: '198.18.0.66',
                  capturedAt: ev.timestamp,
                }))}
              wormCustodyEnabled={emconLevel >= 1}
              infoconLevel={infoconLevel}
            />
          </div>
        </div>
      )}
    </div>
  );
};
