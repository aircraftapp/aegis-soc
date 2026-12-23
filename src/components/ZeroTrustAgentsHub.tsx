import React, { useMemo, useRef, useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Lock,
  KeyRound,
  Cpu,
  Terminal,
  RefreshCw,
  Plus,
  Search,
  Copy,
  Check,
  Download,
  AlertTriangle,
  CheckCircle2,
  Fingerprint,
  Layers,
  Server,
  Sliders,
  Ban,
  RotateCcw,
} from 'lucide-react';
import { DiagramExportButtons } from './DiagramExportButtons';
import { ArchimateModelSpec } from '../utils/diagramExporters';
import { EdrSensor, FirewallNode } from '../types/security';

export type ZeroTrustAgentRuntime =
  | 'Linux eBPF / nftables'
  | 'OpenBSD 7.8 PF'
  | 'FreeBSD 15.0 IPFW'
  | 'Windows WFP'
  | 'macOS EndpointSecurity'
  | 'Kubernetes Ambient Mesh'
  | 'OT / ICS Industrial SDP'
  | 'AI / MCP Policy Proxy';

export type ZeroTrustAgentClass =
  | 'Endpoint & OS'
  | 'Cloud & K8s'
  | 'BSD Sovereign'
  | 'OT/ICS & AI/MCP';

export type ZeroTrustEnforcementMode =
  | 'ENFORCING_DENY_DEFAULT'
  | 'ADAPTIVE_CONTINUOUS'
  | 'AUDIT_OBSERVE';

export type ZeroTrustAgentStatus = 'ATTESTED' | 'STEP_UP_DRIFT' | 'QUARANTINED';

export interface ZeroTrustAgent {
  id: string;
  name: string;
  hostname: string;
  ip: string;
  runtime: ZeroTrustAgentRuntime;
  agentClass: ZeroTrustAgentClass;
  enclave: string;
  spiffeId: string;
  cryptoTransport: string;
  svidThumbprint: string;
  svidTtlMinutes: number;
  enforcementMode: ZeroTrustEnforcementMode;
  status: ZeroTrustAgentStatus;
  trustScore: number;
  autoQuarantineThreshold: number;
  posture: {
    tpmOrEnclaveVerified: boolean;
    diskEncrypted: boolean;
    kernelIntegrityValid: boolean;
    failClosedEnabled: boolean;
    driftReason?: string;
  };
  isolationCommand: string;
  lastAttestedUtc: string;
  version: string;
}

interface ZeroTrustAgentsHubProps {
  firewalls?: FirewallNode[];
  edrSensors?: EdrSensor[];
  onQuarantineNotice?: (message: string) => void;
}

const INITIAL_ZERO_TRUST_AGENTS: ZeroTrustAgent[] = [
  {
    id: 'ZTA-01',
    name: 'K8s Worker eBPF Workload Agent',
    hostname: 'k8s-prod-eu-worker-09.aegis.internal',
    ip: '10.200.4.19',
    runtime: 'Linux eBPF / nftables',
    agentClass: 'Cloud & K8s',
    enclave: 'Cloud K8s Admin',
    spiffeId: 'spiffe://aegiscore.eu/ns/prod-core/sa/zt-ebpf-worker09',
    cryptoTransport: 'SPIFFE SVID + ML-KEM-768 WireGuard',
    svidThumbprint: 'SHA256:9f4a:e21b:88c0:31da',
    svidTtlMinutes: 15,
    enforcementMode: 'ENFORCING_DENY_DEFAULT',
    status: 'ATTESTED',
    trustScore: 96,
    autoQuarantineThreshold: 65,
    posture: {
      tpmOrEnclaveVerified: true,
      diskEncrypted: true,
      kernelIntegrityValid: true,
      failClosedEnabled: true,
    },
    isolationCommand:
      'nft add element inet aegis_ztna quarantine_v4 { 10.200.4.19 } && bpftool map update pinned /sys/fs/bpf/zt_xdp_deny key 10 200 4 19 value 1',
    lastAttestedUtc: '16:09:42Z',
    version: 'aegis-ztagent 3.4.2',
  },
  {
    id: 'ZTA-02',
    name: 'OpenBSD 7.8 Sovereign Edge PEP',
    hostname: 'obsd-edge-par01.aegis.internal',
    ip: '198.51.100.10',
    runtime: 'OpenBSD 7.8 PF',
    agentClass: 'BSD Sovereign',
    enclave: 'Core Ingress Bastion',
    spiffeId: 'spiffe://aegiscore.eu/edge/openbsd/obsd-edge-par01',
    cryptoTransport: 'WireGuard + ML-KEM-1024 Hybrid',
    svidThumbprint: 'SHA256:41c7:08de:b512:7e9a',
    svidTtlMinutes: 15,
    enforcementMode: 'ENFORCING_DENY_DEFAULT',
    status: 'ATTESTED',
    trustScore: 99,
    autoQuarantineThreshold: 75,
    posture: {
      tpmOrEnclaveVerified: true,
      diskEncrypted: true,
      kernelIntegrityValid: true,
      failClosedEnabled: true,
    },
    isolationCommand:
      'pfctl -t ztna_quarantine -T add 198.51.100.10 && pfctl -k 198.51.100.10 && pfctl -a "aegis/zt_lock" -f /etc/pf.zt_deny.conf',
    lastAttestedUtc: '16:10:04Z',
    version: 'aegis-ztagent 3.4.2-obsd',
  },
  {
    id: 'ZTA-03',
    name: 'FreeBSD 15.0 Capsicum Custody Agent',
    hostname: 'fbsd-worm-vault-02.aegis.internal',
    ip: '10.200.8.24',
    runtime: 'FreeBSD 15.0 IPFW',
    agentClass: 'BSD Sovereign',
    enclave: 'SecOps Vault',
    spiffeId: 'spiffe://aegiscore.eu/vault/freebsd/fbsd-worm-vault-02',
    cryptoTransport: 'kTLS 1.3 + ML-DSA-65 mTLS',
    svidThumbprint: 'SHA256:77b2:551c:9a04:cc18',
    svidTtlMinutes: 10,
    enforcementMode: 'ENFORCING_DENY_DEFAULT',
    status: 'ATTESTED',
    trustScore: 98,
    autoQuarantineThreshold: 80,
    posture: {
      tpmOrEnclaveVerified: true,
      diskEncrypted: true,
      kernelIntegrityValid: true,
      failClosedEnabled: true,
    },
    isolationCommand:
      'ipfw table ztna_deny add 10.200.8.24 && ipfw -q add 35 deny log ip from table\\(ztna_deny\\) to any',
    lastAttestedUtc: '16:10:11Z',
    version: 'aegis-ztagent 3.4.2-fbsd',
  },
  {
    id: 'ZTA-04',
    name: 'Windows Tier-0 Admin Workstation Agent',
    hostname: 'win-secops-adm04.corp.internal',
    ip: '10.200.12.74',
    runtime: 'Windows WFP',
    agentClass: 'Endpoint & OS',
    enclave: 'Production DBs',
    spiffeId: 'spiffe://aegiscore.eu/workstation/win/win-secops-adm04',
    cryptoTransport: 'FIDO2 WebAuthn + mTLS 1.3',
    svidThumbprint: 'SHA256:d40e:19a3:6f22:804b',
    svidTtlMinutes: 15,
    enforcementMode: 'ADAPTIVE_CONTINUOUS',
    status: 'STEP_UP_DRIFT',
    trustScore: 68,
    autoQuarantineThreshold: 60,
    posture: {
      tpmOrEnclaveVerified: true,
      diskEncrypted: true,
      kernelIntegrityValid: false,
      failClosedEnabled: true,
      driftReason: 'Unsigned kernel driver load detected; FIDO2 step-up re-attestation required',
    },
    isolationCommand:
      'New-NetFirewallRule -DisplayName "AegisCore-ZT-Isolate" -Direction Outbound -Action Block -Profile Any; Set-NetFirewallProfile -All -DefaultOutboundAction Block',
    lastAttestedUtc: '16:08:55Z',
    version: 'aegis-ztagent 3.4.1-wfp',
  },
  {
    id: 'ZTA-05',
    name: 'macOS Secure Enclave Engineering Agent',
    hostname: 'mac-m4-arch07.corp.internal',
    ip: '10.200.15.31',
    runtime: 'macOS EndpointSecurity',
    agentClass: 'Endpoint & OS',
    enclave: 'Engineering DMZ',
    spiffeId: 'spiffe://aegiscore.eu/workstation/macos/mac-m4-arch07',
    cryptoTransport: 'Secure Enclave P-256 + ML-KEM-768',
    svidThumbprint: 'SHA256:2a81:9c4d:04ef:517c',
    svidTtlMinutes: 30,
    enforcementMode: 'ENFORCING_DENY_DEFAULT',
    status: 'ATTESTED',
    trustScore: 95,
    autoQuarantineThreshold: 65,
    posture: {
      tpmOrEnclaveVerified: true,
      diskEncrypted: true,
      kernelIntegrityValid: true,
      failClosedEnabled: true,
    },
    isolationCommand:
      'echo "block drop quick from any to any" | pfctl -a com.aegiscore/zt_quarantine -f - && pfctl -E',
    lastAttestedUtc: '16:09:58Z',
    version: 'aegis-ztagent 3.4.2-macos',
  },
  {
    id: 'ZTA-06',
    name: 'Ambient Mesh Envoy L7 Identity Proxy',
    hostname: 'k8s-payments-gateway-11.aegis.internal',
    ip: '10.210.2.11',
    runtime: 'Kubernetes Ambient Mesh',
    agentClass: 'Cloud & K8s',
    enclave: 'Production DBs',
    spiffeId: 'spiffe://aegiscore.eu/ns/payments/sa/envoy-zt-pep',
    cryptoTransport: 'SPIFFE X.509 mTLS + OAuth 2.1 DPoP',
    svidThumbprint: 'SHA256:6b19:f07a:2d90:e12f',
    svidTtlMinutes: 5,
    enforcementMode: 'ENFORCING_DENY_DEFAULT',
    status: 'ATTESTED',
    trustScore: 97,
    autoQuarantineThreshold: 70,
    posture: {
      tpmOrEnclaveVerified: true,
      diskEncrypted: true,
      kernelIntegrityValid: true,
      failClosedEnabled: true,
    },
    isolationCommand:
      'kubectl label pod k8s-payments-gateway-11 zt-quarantine=true -n payments && spire-server entry delete -spiffeID spiffe://aegiscore.eu/ns/payments/sa/envoy-zt-pep',
    lastAttestedUtc: '16:10:19Z',
    version: 'aegis-ztagent 3.4.2-mesh',
  },
  {
    id: 'ZTA-07',
    name: 'SCADA OT/ICS Deterministic SDP Agent',
    hostname: 'ot-scada-plc-gw03.plant.internal',
    ip: '10.240.12.14',
    runtime: 'OT / ICS Industrial SDP',
    agentClass: 'OT/ICS & AI/MCP',
    enclave: 'SCADA OT Core',
    spiffeId: 'spiffe://aegiscore.eu/ot-ics/iec62443/ot-scada-plc-gw03',
    cryptoTransport: 'QKD Hybrid Optical Diode + ML-KEM-1024',
    svidThumbprint: 'SHA256:88f1:c309:4412:aa7d',
    svidTtlMinutes: 15,
    enforcementMode: 'ENFORCING_DENY_DEFAULT',
    status: 'ATTESTED',
    trustScore: 98,
    autoQuarantineThreshold: 80,
    posture: {
      tpmOrEnclaveVerified: true,
      diskEncrypted: true,
      kernelIntegrityValid: true,
      failClosedEnabled: true,
    },
    isolationCommand:
      'aegis-ot-sdp isolate --gateway ot-scada-plc-gw03 --freeze-modbus-write --seal-diode',
    lastAttestedUtc: '16:10:02Z',
    version: 'aegis-ztagent 3.4.2-ot',
  },
  {
    id: 'ZTA-08',
    name: 'Agentic SOC MCP Zero-Trust Policy Proxy',
    hostname: 'mcp-agent-proxy-09.aegis.internal',
    ip: '10.200.14.88',
    runtime: 'AI / MCP Policy Proxy',
    agentClass: 'OT/ICS & AI/MCP',
    enclave: 'Agentic AI Enclave',
    spiffeId: 'spiffe://aegiscore.eu/ai-agents/mcp/mcp-agent-proxy-09',
    cryptoTransport: 'OAuth 2.1 PKCE + DPoP + SHA-256 Pin',
    svidThumbprint: 'SHA256:c520:77ab:1e84:09fd',
    svidTtlMinutes: 5,
    enforcementMode: 'ENFORCING_DENY_DEFAULT',
    status: 'ATTESTED',
    trustScore: 94,
    autoQuarantineThreshold: 75,
    posture: {
      tpmOrEnclaveVerified: true,
      diskEncrypted: true,
      kernelIntegrityValid: true,
      failClosedEnabled: true,
    },
    isolationCommand:
      'aegis-mcp revoke-nhi --agent mcp-agent-proxy-09 --require-hitl && illumio-ctl workload label --href /workloads/mcp-09 --set env=QUARANTINE',
    lastAttestedUtc: '16:10:16Z',
    version: 'aegis-ztagent 3.4.2-mcp',
  },
];

function generateThumbprint(): string {
  const seg = () => Math.floor(Math.random() * 0xffff).toString(16).padStart(4, '0');
  return `SHA256:${seg()}:${seg()}:${seg()}:${seg()}`;
}

function nowUtcLabel(): string {
  return new Date().toISOString().slice(11, 19) + 'Z';
}

function runtimeToClass(rt: ZeroTrustAgentRuntime): ZeroTrustAgentClass {
  if (rt === 'OpenBSD 7.8 PF' || rt === 'FreeBSD 15.0 IPFW') return 'BSD Sovereign';
  if (rt === 'Linux eBPF / nftables' || rt === 'Kubernetes Ambient Mesh') return 'Cloud & K8s';
  if (rt === 'Windows WFP' || rt === 'macOS EndpointSecurity') return 'Endpoint & OS';
  return 'OT/ICS & AI/MCP';
}

function defaultIsolationCmd(rt: ZeroTrustAgentRuntime, ip: string, host: string): string {
  switch (rt) {
    case 'OpenBSD 7.8 PF':
      return `pfctl -t ztna_quarantine -T add ${ip} && pfctl -k ${ip} && pfctl -a "aegis/zt_lock" -f /etc/pf.zt_deny.conf`;
    case 'FreeBSD 15.0 IPFW':
      return `ipfw table ztna_deny add ${ip} && ipfw -q add 35 deny log ip from table\\(ztna_deny\\) to any`;
    case 'Linux eBPF / nftables':
      return `nft add element inet aegis_ztna quarantine_v4 { ${ip} } && bpftool map update pinned /sys/fs/bpf/zt_xdp_deny key ${ip.replace(/\./g, ' ')} value 1`;
    case 'Windows WFP':
      return `New-NetFirewallRule -DisplayName "AegisCore-ZT-Isolate-${host}" -Direction Outbound -Action Block -Profile Any; Set-NetFirewallProfile -All -DefaultOutboundAction Block`;
    case 'macOS EndpointSecurity':
      return `echo "block drop quick from any to any" | pfctl -a com.aegiscore/zt_quarantine -f - && pfctl -E`;
    case 'Kubernetes Ambient Mesh':
      return `kubectl label pod ${host} zt-quarantine=true && spire-server entry delete -spiffeID spiffe://aegiscore.eu/workloads/${host}`;
    case 'OT / ICS Industrial SDP':
      return `aegis-ot-sdp isolate --gateway ${host} --freeze-modbus-write --seal-diode`;
    case 'AI / MCP Policy Proxy':
      return `aegis-mcp revoke-nhi --agent ${host} --require-hitl && illumio-ctl workload label --href /workloads/${host} --set env=QUARANTINE`;
  }
}

export const ZeroTrustAgentsHub: React.FC<ZeroTrustAgentsHubProps> = ({
  firewalls = [],
  edrSensors = [],
  onQuarantineNotice,
}) => {
  const [activeTab, setActiveTab] = useState<'fleet' | 'builder' | 'architecture'>('fleet');
  const [agents, setAgents] = useState<ZeroTrustAgent[]>(INITIAL_ZERO_TRUST_AGENTS);
  const [classFilter, setClassFilter] = useState<'ALL' | ZeroTrustAgentClass>('ALL');
  const [statusFilter, setStatusFilter] = useState<'ALL' | ZeroTrustAgentStatus>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedAgentId, setSelectedAgentId] = useState<string>('ZTA-01');
  const [rotationCount, setRotationCount] = useState<number>(142);
  const [actionBanner, setActionBanner] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Builder State
  const [builderName, setBuilderName] = useState('Sovereign Edge Zero Trust Agent');
  const [builderHostname, setBuilderHostname] = useState('zt-node-fra-04.aegis.internal');
  const [builderIp, setBuilderIp] = useState('10.200.18.44');
  const [builderRuntime, setBuilderRuntime] = useState<ZeroTrustAgentRuntime>('Linux eBPF / nftables');
  const [builderEnclave, setBuilderEnclave] = useState('Production DBs');
  const [builderCrypto, setBuilderCrypto] = useState('SPIFFE SVID + ML-KEM-768 WireGuard');
  const [builderSvidTtl, setBuilderSvidTtl] = useState<number>(15);
  const [builderRequireTpm, setBuilderRequireTpm] = useState<boolean>(true);
  const [builderRequireDiskEnc, setBuilderRequireDiskEnc] = useState<boolean>(true);
  const [builderFailClosed, setBuilderFailClosed] = useState<boolean>(true);
  const [builderThreshold, setBuilderThreshold] = useState<number>(70);

  const archSvgRef = useRef<SVGSVGElement | null>(null);

  const notify = (msg: string) => {
    setActionBanner(msg);
    if (onQuarantineNotice) onQuarantineNotice(msg);
    setTimeout(() => {
      setActionBanner((prev) => (prev === msg ? null : prev));
    }, 4500);
  };

  const handleCopyText = (key: string, text: string) => {
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
    setCopiedKey(key);
    setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 2000);
  };

  const filteredAgents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return agents.filter((a) => {
      if (classFilter !== 'ALL' && a.agentClass !== classFilter) return false;
      if (statusFilter !== 'ALL' && a.status !== statusFilter) return false;
      if (!q) return true;
      const haystack = `${a.id} ${a.name} ${a.hostname} ${a.ip} ${a.runtime} ${a.enclave} ${a.spiffeId}`.toLowerCase();
      return haystack.includes(q);
    });
  }, [agents, classFilter, statusFilter, searchQuery]);

  const selectedAgent = useMemo(
    () => agents.find((a) => a.id === selectedAgentId) || agents[0],
    [agents, selectedAgentId]
  );

  const metrics = useMemo(() => {
    const total = agents.length;
    const attested = agents.filter((a) => a.status === 'ATTESTED').length;
    const quarantined = agents.filter((a) => a.status === 'QUARANTINED').length;
    const drift = agents.filter((a) => a.status === 'STEP_UP_DRIFT').length;
    const avgTrust = total > 0 ? Math.round(agents.reduce((s, a) => s + a.trustScore, 0) / total) : 0;
    const tpmRate = total > 0 ? Math.round((agents.filter((a) => a.posture.tpmOrEnclaveVerified).length / total) * 100) : 0;
    return { total, attested, quarantined, drift, avgTrust, tpmRate };
  }, [agents]);

  // Interactive Agent Operations
  const handleAttestAgent = (agentId: string) => {
    const ts = nowUtcLabel();
    setAgents((prev) =>
      prev.map((a) => {
        if (a.id !== agentId) return a;
        return {
          ...a,
          status: 'ATTESTED',
          trustScore: Math.min(99, Math.max(94, a.trustScore + 12)),
          posture: {
            tpmOrEnclaveVerified: true,
            diskEncrypted: true,
            kernelIntegrityValid: true,
            failClosedEnabled: true,
            driftReason: undefined,
          },
          lastAttestedUtc: ts,
        };
      })
    );
    const target = agents.find((a) => a.id === agentId);
    if (target) {
      notify(`Continuous hardware attestation verified for ${target.hostname} (${target.id}). Trust score restored.`);
    }
  };

  const handleRotateSvid = (agentId: string) => {
    const thumb = generateThumbprint();
    const ts = nowUtcLabel();
    setAgents((prev) =>
      prev.map((a) => (a.id === agentId ? { ...a, svidThumbprint: thumb, lastAttestedUtc: ts } : a))
    );
    setRotationCount((c) => c + 1);
    const target = agents.find((a) => a.id === agentId);
    if (target) {
      notify(`Rotated short-lived SPIFFE SVID & PQC session key for ${target.hostname} (${thumb}).`);
    }
  };

  const handleSimulateDrift = (agentId: string) => {
    const ts = nowUtcLabel();
    let driftOutcome = 'STEP_UP_DRIFT';
    setAgents((prev) =>
      prev.map((a) => {
        if (a.id !== agentId) return a;
        const droppedScore = Math.max(28, a.autoQuarantineThreshold - 14);
        const shouldQuarantine = a.enforcementMode === 'ENFORCING_DENY_DEFAULT';
        driftOutcome = shouldQuarantine ? 'QUARANTINED' : 'STEP_UP_DRIFT';
        return {
          ...a,
          status: shouldQuarantine ? 'QUARANTINED' : 'STEP_UP_DRIFT',
          trustScore: droppedScore,
          posture: {
            ...a.posture,
            kernelIntegrityValid: false,
            tpmOrEnclaveVerified: false,
            driftReason: shouldQuarantine
              ? 'TPM 2.0 PCR-7 mismatch & unsigned syscall — auto-quarantined fail-closed'
              : 'TPM 2.0 posture drift detected — FIDO2 step-up verification enforced',
          },
          lastAttestedUtc: ts,
        };
      })
    );
    const target = agents.find((a) => a.id === agentId);
    if (target) {
      notify(
        driftOutcome === 'QUARANTINED'
          ? `Zero Trust Fail-Closed triggered on ${target.hostname}: TPM quote mismatch caused immediate local PEP quarantine.`
          : `Posture drift injected on ${target.hostname}: stepped down to FIDO2 MFA verification.`
      );
    }
  };

  const handleToggleQuarantine = (agentId: string) => {
    const target = agents.find((a) => a.id === agentId);
    if (!target) return;
    const isQuarantined = target.status === 'QUARANTINED';
    const ts = nowUtcLabel();
    setAgents((prev) =>
      prev.map((a) => {
        if (a.id !== agentId) return a;
        if (isQuarantined) {
          return {
            ...a,
            status: 'ATTESTED',
            trustScore: 95,
            posture: {
              tpmOrEnclaveVerified: true,
              diskEncrypted: true,
              kernelIntegrityValid: true,
              failClosedEnabled: true,
              driftReason: undefined,
            },
            lastAttestedUtc: ts,
          };
        }
        return {
          ...a,
          status: 'QUARANTINED',
          trustScore: 14,
          posture: {
            ...a.posture,
            failClosedEnabled: true,
            driftReason: 'Operator-initiated Zero Trust microsegment quarantine active',
          },
          lastAttestedUtc: ts,
        };
      })
    );
    notify(
      isQuarantined
        ? `Released ${target.hostname} from quarantine after posture verification.`
        : `Quarantined ${target.hostname} (${target.ip}) via ${target.runtime} local PEP fail-closed lock.`
    );
  };

  const handleCycleMode = (agentId: string) => {
    setAgents((prev) =>
      prev.map((a) => {
        if (a.id !== agentId) return a;
        const nextMode: ZeroTrustEnforcementMode =
          a.enforcementMode === 'ENFORCING_DENY_DEFAULT'
            ? 'ADAPTIVE_CONTINUOUS'
            : a.enforcementMode === 'ADAPTIVE_CONTINUOUS'
            ? 'AUDIT_OBSERVE'
            : 'ENFORCING_DENY_DEFAULT';
        return { ...a, enforcementMode: nextMode };
      })
    );
  };

  const handleRotateAllSvids = () => {
    const ts = nowUtcLabel();
    setAgents((prev) =>
      prev.map((a) => ({
        ...a,
        svidThumbprint: generateThumbprint(),
        lastAttestedUtc: ts,
      }))
    );
    setRotationCount((c) => c + agents.length);
    notify(`Fleet-wide Zero Trust rotation complete: ${agents.length} SPIFFE X.509 SVIDs and ML-KEM keys refreshed.`);
  };

  // Live synthesized agent config for Builder tab
  const generatedAgentConfig = useMemo(() => {
    const safeHost = (builderHostname.trim() || 'zt-node-01.aegis.internal').replace(/[^a-zA-Z0-9.-]/g, '');
    const safeIp = builderIp.trim() || '10.200.18.44';
    const safeSlug = safeHost.split('.')[0] || 'zt-node';
    const spiffe = `spiffe://aegiscore.eu/enclave/${builderEnclave.toLowerCase().replace(/[^a-z0-9]+/g, '-')}/${safeSlug}`;
    const isoCmd = defaultIsolationCmd(builderRuntime, safeIp, safeSlug);

    const yamlManifest = `# AegisCore Zero Trust Agent Manifest (NIST SP 800-207 Continuous PEP)
apiVersion: zerotrust.aegiscore.eu/v1
kind: ZeroTrustAgent
metadata:
  name: ${safeSlug}
  displayName: "${builderName.trim() || 'Zero Trust Agent'}"
  hostname: ${safeHost}
  enclave: "${builderEnclave}"
  runtime: "${builderRuntime}"
identity:
  spiffeId: "${spiffe}"
  cryptoTransport: "${builderCrypto}"
  svidRotationMinutes: ${builderSvidTtl}
  requireFido2StepUp: true
posturePolicy:
  continuousEvalIntervalSec: 30
  requireHardwareTpmOrEnclave: ${builderRequireTpm}
  requireFullDiskEncryption: ${builderRequireDiskEnc}
  failClosedOnControlPlaneLoss: ${builderFailClosed}
  autoQuarantineBelowTrustScore: ${builderThreshold}
localEnforcement:
  defaultPolicy: DENY_ALL_UNATTESTED
  isolationCommand: |
    ${isoCmd}`;

    const bootstrapScript =
      builderRuntime === 'Windows WFP'
        ? `# PowerShell 7+ Zero Trust Agent Bootstrap (${safeHost})\nInvoke-WebRequest -Uri "https://pdp.aegiscore.internal/agents/win-wfp/aegis-ztagent.msi" -OutFile "$env:TEMP\\aegis-ztagent.msi"\nmsiexec /i "$env:TEMP\\aegis-ztagent.msi" /qn SPIFFE_ID="${spiffe}" REQUIRE_TPM="${builderRequireTpm}" FAIL_CLOSED="${builderFailClosed}"\nStart-Service AegisZeroTrustAgent`
        : builderRuntime === 'OpenBSD 7.8 PF'
        ? `# OpenBSD 7.8 Zero Trust Agent Bootstrap (${safeHost})\npkg_add aegis-ztagent spire-agent\ninstall -m 0600 aegis-ztagent.yaml /etc/aegis/ztagent.yaml\nrcctl enable aegis_ztagent && rcctl start aegis_ztagent\npfctl -a "aegis/zt_default_deny" -f /etc/pf.zt_base.conf`
        : builderRuntime === 'FreeBSD 15.0 IPFW'
        ? `# FreeBSD 15.0 Capsicum Zero Trust Agent Bootstrap (${safeHost})\npkg install -y aegis-ztagent spire-agent\ninstall -m 0600 aegis-ztagent.yaml /usr/local/etc/aegis/ztagent.yaml\nsysrc aegis_ztagent_enable="YES" && service aegis_ztagent start`
        : `# POSIX / Linux / K8s Zero Trust Agent Bootstrap (${safeHost})\ncurl -fsSL --tlsv1.3 https://pdp.aegiscore.internal/install-ztagent.sh | sh -s -- \\\n  --spiffe-id "${spiffe}" \\\n  --runtime "${builderRuntime}" \\\n  --svid-ttl "${builderSvidTtl}m" \\\n  --min-trust-score ${builderThreshold}${builderFailClosed ? ' \\\n  --fail-closed' : ''}`;

    return { spiffe, isoCmd, yamlManifest, bootstrapScript, safeHost, safeIp };
  }, [
    builderName,
    builderHostname,
    builderIp,
    builderRuntime,
    builderEnclave,
    builderCrypto,
    builderSvidTtl,
    builderRequireTpm,
    builderRequireDiskEnc,
    builderFailClosed,
    builderThreshold,
  ]);

  const handleDeployBuiltAgent = (e: React.FormEvent) => {
    e.preventDefault();
    const nextNum = agents.length + 1;
    const newId = `ZTA-${String(nextNum).padStart(2, '0')}`;
    const newAgent: ZeroTrustAgent = {
      id: newId,
      name: builderName.trim() || `Zero Trust Agent ${newId}`,
      hostname: generatedAgentConfig.safeHost,
      ip: generatedAgentConfig.safeIp,
      runtime: builderRuntime,
      agentClass: runtimeToClass(builderRuntime),
      enclave: builderEnclave,
      spiffeId: generatedAgentConfig.spiffe,
      cryptoTransport: builderCrypto,
      svidThumbprint: generateThumbprint(),
      svidTtlMinutes: builderSvidTtl,
      enforcementMode: builderFailClosed ? 'ENFORCING_DENY_DEFAULT' : 'ADAPTIVE_CONTINUOUS',
      status: 'ATTESTED',
      trustScore: 97,
      autoQuarantineThreshold: builderThreshold,
      posture: {
        tpmOrEnclaveVerified: builderRequireTpm,
        diskEncrypted: builderRequireDiskEnc,
        kernelIntegrityValid: true,
        failClosedEnabled: builderFailClosed,
      },
      isolationCommand: generatedAgentConfig.isoCmd,
      lastAttestedUtc: nowUtcLabel(),
      version: 'aegis-ztagent 3.4.2',
    };
    setAgents((prev) => [newAgent, ...prev]);
    setSelectedAgentId(newId);
    setActiveTab('fleet');
    notify(`Provisioned and attested new Zero Trust Agent ${newId} (${newAgent.hostname}) into ${newAgent.enclave}.`);
  };

  const handleDownloadManifest = () => {
    const blob = new Blob([generatedAgentConfig.yamlManifest], { type: 'text/yaml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${generatedAgentConfig.safeHost.split('.')[0] || 'aegis'}_ztagent.yaml`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const getArchimateSpec = (): ArchimateModelSpec => ({
    modelId: 'aegiscore-zero-trust-agents-nist-800-207',
    modelName: 'AegisCore Zero Trust Agents & Continuous Attestation Plane (NIST SP 800-207)',
    documentation:
      'End-to-end Zero Trust Agent control and data plane architecture integrating local Policy Enforcement Points (OpenBSD PF, FreeBSD IPFW, Linux eBPF/XDP, Windows WFP, macOS EndpointSecurity, K8s Envoy, AI MCP Proxy) with SPIFFE/SPIRE SVID issuance, hardware TPM 2.0 attestation, and ML-KEM PQC mTLS tunnels.',
    viewName: 'Zero Trust Agents Architecture (PEP / PDP / SPIFFE CA)',
    nodes: [
      {
        id: 'zt-agent-pep',
        name: `1. Multi-OS Zero Trust Agents (${agents.length} Active)`,
        type: 'Node',
        documentation: 'Local Policy Enforcement Points enforcing default-deny microsegmentation on Linux eBPF, OpenBSD PF, FreeBSD IPFW, Windows WFP, macOS, K8s, OT/ICS, and MCP proxies.',
        x: 24,
        y: 60,
        w: 205,
        h: 92,
        fillRgb: [207, 250, 254],
        lineRgb: [8, 145, 178],
        properties: { ActiveAgents: String(agents.length), Attested: String(metrics.attested) },
      },
      {
        id: 'zt-spiffe-tpm',
        name: '2. SPIFFE/SPIRE CA & TPM 2.0 Attestor',
        type: 'TechnologyService',
        documentation: 'Issues short-lived 5–15m X.509 SVIDs and verifies hardware TPM 2.0 PCR-0/PCR-7 and Secure Enclave measurements.',
        x: 268,
        y: 60,
        w: 210,
        h: 92,
        fillRgb: [209, 250, 229],
        lineRgb: [5, 150, 105],
        properties: { Identity: 'SPIFFE X.509 SVID', PQC: 'ML-KEM-768 / ML-DSA-65' },
      },
      {
        id: 'zt-pdp-engine',
        name: '3. Continuous Trust PDP Engine',
        type: 'ApplicationComponent',
        documentation: 'Computes real-time 0–100 trust scores from posture, EDR telemetry, and identity signals every 30s; dispatches step-up MFA or fail-closed quarantine.',
        x: 516,
        y: 60,
        w: 205,
        h: 92,
        fillRgb: [254, 243, 199],
        lineRgb: [217, 119, 6],
        properties: { AvgTrustScore: `${metrics.avgTrust}%`, Standard: 'NIST SP 800-207' },
      },
      {
        id: 'zt-enclave-mesh',
        name: '4. Protected Enclaves & Sovereign Firewalls',
        type: 'CommunicationNetwork',
        documentation: `Synchronized with ${firewalls.length || 6} multi-OS firewalls and ${edrSensors.length || 6} EDR sensors across IT, Cloud K8s, OT/ICS, and Agentic AI enclaves.`,
        x: 760,
        y: 60,
        w: 215,
        h: 92,
        fillRgb: [237, 233, 254],
        lineRgb: [124, 58, 237],
      },
    ],
    relationships: [
      { id: 'zt-r1', type: 'Flow', sourceId: 'zt-agent-pep', targetId: 'zt-spiffe-tpm', name: 'TPM Quote & SVID CSR' },
      { id: 'zt-r2', type: 'Serving', sourceId: 'zt-spiffe-tpm', targetId: 'zt-pdp-engine', name: 'Verified Identity & Posture' },
      { id: 'zt-r3', type: 'Triggering', sourceId: 'zt-pdp-engine', targetId: 'zt-enclave-mesh', name: 'Permit / Step-Up / Quarantine' },
    ],
  });

  const modeLabel = (mode: ZeroTrustEnforcementMode) => {
    if (mode === 'ENFORCING_DENY_DEFAULT') return 'Enforcing · Deny-Default';
    if (mode === 'ADAPTIVE_CONTINUOUS') return 'Adaptive · Continuous';
    return 'Audit · Observe-Only';
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span className="text-cyan-300 font-semibold">NIST SP 800-207 · Local PEP Fleet</span>
              <span aria-hidden="true">·</span>
              <span>SPIFFE / SPIRE X.509 SVID</span>
              <span aria-hidden="true">·</span>
              <span>TPM 2.0 &amp; ML-KEM-768 PQC</span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums text-emerald-300">{metrics.attested}/{metrics.total} Hardware Attested</span>
            </div>
            <h1 className="text-xl sm:text-2xl font-bold text-white flex items-center gap-2.5">
              <Fingerprint className="w-6 h-6 text-cyan-400 shrink-0" />
              <span>Zero Trust Agents — Continuous Attestation &amp; Local PEP Orchestrator</span>
            </h1>
            <p className="text-xs sm:text-sm text-slate-300 max-w-4xl leading-relaxed">
              Build, provision, and govern lightweight Zero Trust agents across Linux eBPF/XDP, OpenBSD 7.8 PF, FreeBSD 15.0 Capsicum, Windows WFP, macOS EndpointSecurity, Kubernetes Ambient Mesh, SCADA OT gateways, and Agentic AI MCP proxies. Every agent enforces default-deny access with short-lived SPIFFE SVIDs and automatic fail-closed quarantine on posture drift.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={handleRotateAllSvids}
              className="px-3.5 py-2 rounded-lg bg-slate-850 hover:bg-slate-800 border border-slate-700 text-slate-100 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
            >
              <RefreshCw className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>Rotate All SVIDs</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('builder')}
              className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Plus className="w-4 h-4 shrink-0" />
              <span>Build New Agent</span>
            </button>
          </div>
        </div>

        {/* High-Contrast KPI Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="scc-kpi-card bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-1">
            <div className="text-xs font-semibold text-slate-300">Active Zero Trust Agents</div>
            <div className="text-2xl font-extrabold font-mono tabular-nums text-white">
              {metrics.total}
            </div>
            <div className="text-[11px] font-mono text-cyan-300">
              {firewalls.length || 6} Firewalls · {edrSensors.length || 6} EDR Linked
            </div>
          </div>

          <div className="scc-kpi-card bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-1">
            <div className="text-xs font-semibold text-slate-300">Hardware TPM / Enclave Rate</div>
            <div className="text-2xl font-extrabold font-mono tabular-nums text-emerald-300">
              {metrics.tpmRate}%
            </div>
            <div className="text-[11px] font-mono text-slate-400">
              {metrics.attested} Attested · {metrics.drift} Drift
            </div>
          </div>

          <div className="scc-kpi-card bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-1">
            <div className="text-xs font-semibold text-slate-300">Mean Continuous Trust Score</div>
            <div className="text-2xl font-extrabold font-mono tabular-nums text-cyan-300">
              {metrics.avgTrust} / 100
            </div>
            <div className="text-[11px] font-mono text-slate-400">Re-evaluated every 30s</div>
          </div>

          <div className="scc-kpi-card bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-1">
            <div className="text-xs font-semibold text-slate-300">SVID Rotations &amp; Quarantined</div>
            <div className="text-2xl font-extrabold font-mono tabular-nums text-white">
              {rotationCount}{' '}
              <span className={`text-sm font-semibold ${metrics.quarantined > 0 ? 'text-rose-300' : 'text-emerald-300'}`}>
                ({metrics.quarantined} Isolated)
              </span>
            </div>
            <div className="text-[11px] font-mono text-slate-400">Short-lived mTLS + ML-KEM</div>
          </div>
        </div>

        {/* Live Action Notice */}
        {actionBanner && (
          <div
            role="status"
            className="px-4 py-2.5 rounded-lg bg-slate-950 border border-cyan-500/60 text-xs font-mono text-cyan-200 flex items-center justify-between gap-3"
          >
            <span className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{actionBanner}</span>
            </span>
            <button
              type="button"
              onClick={() => setActionBanner(null)}
              className="text-slate-400 hover:text-white cursor-pointer"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* Workspace Navigation Tabs */}
        <div
          role="tablist"
          aria-label="Zero Trust Agents workspace sections"
          className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs"
        >
          {(
            [
              { id: 'fleet', label: `01. Active Agent Fleet (${agents.length})`, icon: Server },
              { id: 'builder', label: '02. Build & Provision Agent', icon: Sliders },
              { id: 'architecture', label: '03. NIST 800-207 Architecture & Export', icon: Layers },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={isActive}
                onClick={() => setActiveTab(tab.id)}
                className={`px-3 py-1.5 rounded-md font-medium transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0 ${
                  isActive
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>
      </section>

      {/* TAB 1: ACTIVE AGENT FLEET */}
      {activeTab === 'fleet' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Left: Filterable Agent Fleet Table */}
          <div className="xl:col-span-8 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs">
                {(
                  ['ALL', 'Endpoint & OS', 'Cloud & K8s', 'BSD Sovereign', 'OT/ICS & AI/MCP'] as const
                ).map((cls) => (
                  <button
                    key={cls}
                    type="button"
                    onClick={() => setClassFilter(cls)}
                    className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                      classFilter === cls
                        ? 'bg-slate-800 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {cls === 'ALL' ? 'All Classes' : cls}
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value as 'ALL' | ZeroTrustAgentStatus)}
                  aria-label="Filter agents by attestation status"
                  className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 font-mono cursor-pointer"
                >
                  <option value="ALL">Status: All</option>
                  <option value="ATTESTED">Attested</option>
                  <option value="STEP_UP_DRIFT">Step-Up / Drift</option>
                  <option value="QUARANTINED">Quarantined</option>
                </select>

                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search host, SPIFFE, IP..."
                    aria-label="Search Zero Trust agents"
                    className="pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-100 placeholder-slate-400 focus:outline-none focus:border-cyan-400 w-48"
                  />
                </div>
              </div>
            </div>

            {filteredAgents.length === 0 ? (
              <div className="p-8 text-center space-y-2">
                <p className="text-xs font-mono text-slate-400">
                  No Zero Trust agents match your current class, status, or search filter.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setClassFilter('ALL');
                    setStatusFilter('ALL');
                    setSearchQuery('');
                  }}
                  className="px-3 py-1.5 rounded-md bg-slate-850 hover:bg-slate-800 border border-slate-700 text-xs text-cyan-300 font-semibold cursor-pointer"
                >
                  Reset Filters
                </button>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-[11px] font-mono">
                      <th className="py-3 px-4">Agent &amp; Hostname</th>
                      <th className="py-3 px-3">Runtime &amp; Enclave</th>
                      <th className="py-3 px-3">Trust</th>
                      <th className="py-3 px-3">Posture State</th>
                      <th className="py-3 px-4 text-right">Controls</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {filteredAgents.map((agent) => {
                      const isSelected = selectedAgent?.id === agent.id;
                      const scoreColor =
                        agent.trustScore >= 85
                          ? 'text-emerald-300'
                          : agent.trustScore >= 60
                          ? 'text-amber-300'
                          : 'text-rose-300';
                      const statusColor =
                        agent.status === 'ATTESTED'
                          ? 'text-emerald-300'
                          : agent.status === 'STEP_UP_DRIFT'
                          ? 'text-amber-300'
                          : 'text-rose-300';
                      const statusText =
                        agent.status === 'ATTESTED'
                          ? 'Attested'
                          : agent.status === 'STEP_UP_DRIFT'
                          ? 'Step-Up Drift'
                          : 'Quarantined';

                      return (
                        <tr
                          key={agent.id}
                          onClick={() => setSelectedAgentId(agent.id)}
                          className={`cursor-pointer transition-colors ${
                            isSelected ? 'bg-slate-850' : 'hover:bg-slate-950/60'
                          }`}
                        >
                          <td className="py-3 px-4 align-top">
                            <div className="flex items-center gap-1.5 font-mono text-[11px]">
                              <span className="text-cyan-300 font-bold">{agent.id}</span>
                              <span className="text-slate-500" aria-hidden="true">·</span>
                              <span className="text-slate-300">{agent.ip}</span>
                            </div>
                            <div className="font-semibold text-slate-100 mt-0.5">{agent.name}</div>
                            <div className="font-mono text-[11px] text-slate-400 truncate max-w-[230px]">
                              {agent.hostname}
                            </div>
                          </td>

                          <td className="py-3 px-3 align-top">
                            <div className="text-slate-100 font-medium">{agent.runtime}</div>
                            <div className="text-[11px] text-slate-400 mt-0.5">{agent.enclave}</div>
                            <div className="text-[10px] font-mono text-slate-400 mt-0.5">
                              {modeLabel(agent.enforcementMode)}
                            </div>
                          </td>

                          <td className="py-3 px-3 align-top font-mono tabular-nums">
                            <div className={`text-sm font-bold ${scoreColor}`}>{agent.trustScore}</div>
                            <div className="text-[10px] text-slate-400">Min {agent.autoQuarantineThreshold}</div>
                          </td>

                          <td className="py-3 px-3 align-top">
                            <div className={`font-semibold text-xs inline-flex items-center gap-1 ${statusColor}`}>
                              {agent.status === 'ATTESTED' ? (
                                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                              ) : agent.status === 'STEP_UP_DRIFT' ? (
                                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                              ) : (
                                <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                              )}
                              <span>{statusText}</span>
                            </div>
                            <div className="text-[10px] font-mono text-slate-400 mt-0.5">
                              TTL {agent.svidTtlMinutes}m · {agent.lastAttestedUtc}
                            </div>
                          </td>

                          <td
                            className="py-3 px-4 align-top text-right"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => handleAttestAgent(agent.id)}
                                title="Run continuous TPM & posture attestation"
                                className="px-2 py-1 rounded-md bg-slate-850 hover:bg-slate-800 border border-slate-700 text-emerald-300 text-[11px] font-semibold cursor-pointer whitespace-nowrap"
                              >
                                Attest
                              </button>
                              <button
                                type="button"
                                onClick={() => handleRotateSvid(agent.id)}
                                title="Rotate SPIFFE SVID & PQC session key"
                                className="px-2 py-1 rounded-md bg-slate-850 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-[11px] font-semibold cursor-pointer whitespace-nowrap"
                              >
                                Rotate
                              </button>
                              <button
                                type="button"
                                onClick={() => handleToggleQuarantine(agent.id)}
                                className={`px-2 py-1 rounded-md border text-[11px] font-semibold cursor-pointer whitespace-nowrap ${
                                  agent.status === 'QUARANTINED'
                                    ? 'bg-emerald-950/70 border-emerald-600 text-emerald-200 hover:bg-emerald-900/70'
                                    : 'bg-rose-950/70 border-rose-600 text-rose-200 hover:bg-rose-900/70'
                                }`}
                              >
                                {agent.status === 'QUARANTINED' ? 'Release' : 'Isolate'}
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Right: Selected Agent Deep Telemetry & Policy Inspector */}
          {selectedAgent && (
            <aside className="xl:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <div className="space-y-1 border-b border-slate-800 pb-3">
                <div className="flex items-center justify-between gap-2 text-xs font-mono">
                  <span className="text-cyan-300 font-bold">{selectedAgent.id}</span>
                  <span className="text-slate-400">{selectedAgent.version}</span>
                </div>
                <h2 className="text-base font-bold text-white">{selectedAgent.name}</h2>
                <div className="text-xs font-mono text-slate-300 break-all">{selectedAgent.spiffeId}</div>
              </div>

              {/* Posture Verification Checklist */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-200">Hardware &amp; Runtime Posture Signals</div>
                <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between">
                    <span className="text-slate-300">TPM / Enclave</span>
                    <span className={selectedAgent.posture.tpmOrEnclaveVerified ? 'text-emerald-300 font-bold' : 'text-rose-300 font-bold'}>
                      {selectedAgent.posture.tpmOrEnclaveVerified ? 'PASS' : 'FAIL'}
                    </span>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between">
                    <span className="text-slate-300">Disk Crypto</span>
                    <span className={selectedAgent.posture.diskEncrypted ? 'text-emerald-300 font-bold' : 'text-rose-300 font-bold'}>
                      {selectedAgent.posture.diskEncrypted ? 'AES-256' : 'UNENC'}
                    </span>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between">
                    <span className="text-slate-300">Kernel IMA</span>
                    <span className={selectedAgent.posture.kernelIntegrityValid ? 'text-emerald-300 font-bold' : 'text-rose-300 font-bold'}>
                      {selectedAgent.posture.kernelIntegrityValid ? 'SIGNED' : 'DRIFT'}
                    </span>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between">
                    <span className="text-slate-300">Fail-Closed</span>
                    <span className="text-cyan-300 font-bold">
                      {selectedAgent.posture.failClosedEnabled ? 'ARMED' : 'OPEN'}
                    </span>
                  </div>
                </div>
                {selectedAgent.posture.driftReason && (
                  <div className="p-2.5 rounded-lg bg-rose-950/50 border border-rose-500/60 text-xs text-rose-200 leading-relaxed">
                    <strong className="font-semibold text-rose-100">Active Drift Finding: </strong>
                    {selectedAgent.posture.driftReason}
                  </div>
                )}
              </div>

              {/* Cryptographic Identity Metadata */}
              <div className="space-y-1.5 text-xs border-t border-slate-800 pt-3">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Transport Cipher</span>
                  <span className="font-mono text-slate-100 text-right">{selectedAgent.cryptoTransport}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Active SVID Digest</span>
                  <span className="font-mono text-cyan-300">{selectedAgent.svidThumbprint}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Enforcement Mode</span>
                  <button
                    type="button"
                    onClick={() => handleCycleMode(selectedAgent.id)}
                    className="font-mono text-emerald-300 hover:text-emerald-200 underline decoration-dotted cursor-pointer"
                  >
                    {modeLabel(selectedAgent.enforcementMode)}
                  </button>
                </div>
              </div>

              {/* Local PEP Isolation Command */}
              <div className="space-y-1.5 border-t border-slate-800 pt-3">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Native OS Fail-Closed Command</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => handleCopyText(`iso-${selectedAgent.id}`, selectedAgent.isolationCommand)}
                    className="text-[11px] font-mono text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1 cursor-pointer"
                  >
                    {copiedKey === `iso-${selectedAgent.id}` ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedKey === `iso-${selectedAgent.id}` ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-amber-200 overflow-x-auto whitespace-pre-wrap break-all">
                  {selectedAgent.isolationCommand}
                </pre>
              </div>

              {/* Quick Inspector Actions */}
              <div className="grid grid-cols-2 gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => handleSimulateDrift(selectedAgent.id)}
                  className="px-3 py-2 rounded-lg bg-amber-950/60 hover:bg-amber-900/60 border border-amber-600/70 text-amber-200 text-xs font-semibold inline-flex items-center justify-center gap-1.5 cursor-pointer"
                >
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  <span>Simulate Drift</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleToggleQuarantine(selectedAgent.id)}
                  className={`px-3 py-2 rounded-lg border text-xs font-semibold inline-flex items-center justify-center gap-1.5 cursor-pointer ${
                    selectedAgent.status === 'QUARANTINED'
                      ? 'bg-emerald-600 hover:bg-emerald-500 border-emerald-500 text-white'
                      : 'bg-rose-600 hover:bg-rose-500 border-rose-500 text-white'
                  }`}
                >
                  {selectedAgent.status === 'QUARANTINED' ? (
                    <>
                      <RotateCcw className="w-3.5 h-3.5 shrink-0" />
                      <span>Release Node</span>
                    </>
                  ) : (
                    <>
                      <Ban className="w-3.5 h-3.5 shrink-0" />
                      <span>Quarantine PEP</span>
                    </>
                  )}
                </button>
              </div>
            </aside>
          )}
        </div>
      )}

      {/* TAB 2: BUILD & PROVISION AGENT */}
      {activeTab === 'builder' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <form
            onSubmit={handleDeployBuiltAgent}
            className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
          >
            <div className="space-y-1 border-b border-slate-800 pb-3">
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Cpu className="w-4 h-4 text-cyan-400" />
                <span>Zero Trust Agent Provisioning Builder</span>
              </h2>
              <p className="text-xs text-slate-300">
                Configure hardware attestation, SPIFFE SVID cadence, and OS-native fail-closed firewall enforcement, then deploy directly to your live fleet.
              </p>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-200 font-semibold mb-1">Agent Display Name</label>
                <input
                  type="text"
                  required
                  value={builderName}
                  onChange={(e) => setBuilderName(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-400"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-200 font-semibold mb-1">Target Hostname / FQDN</label>
                  <input
                    type="text"
                    required
                    value={builderHostname}
                    onChange={(e) => setBuilderHostname(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono focus:outline-none focus:border-cyan-400"
                  />
                </div>
                <div>
                  <label className="block text-slate-200 font-semibold mb-1">Workload / Node IP</label>
                  <input
                    type="text"
                    required
                    value={builderIp}
                    onChange={(e) => setBuilderIp(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono focus:outline-none focus:border-cyan-400"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-200 font-semibold mb-1">OS / PEP Enforcement Runtime</label>
                  <select
                    value={builderRuntime}
                    onChange={(e) => setBuilderRuntime(e.target.value as ZeroTrustAgentRuntime)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 cursor-pointer"
                  >
                    <option value="Linux eBPF / nftables">Linux eBPF / nftables</option>
                    <option value="OpenBSD 7.8 PF">OpenBSD 7.8 PF</option>
                    <option value="FreeBSD 15.0 IPFW">FreeBSD 15.0 IPFW</option>
                    <option value="Windows WFP">Windows WFP</option>
                    <option value="macOS EndpointSecurity">macOS EndpointSecurity</option>
                    <option value="Kubernetes Ambient Mesh">Kubernetes Ambient Mesh</option>
                    <option value="OT / ICS Industrial SDP">OT / ICS Industrial SDP</option>
                    <option value="AI / MCP Policy Proxy">AI / MCP Policy Proxy</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-200 font-semibold mb-1">Protected Enclave</label>
                  <select
                    value={builderEnclave}
                    onChange={(e) => setBuilderEnclave(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 cursor-pointer"
                  >
                    <option value="Production DBs">Production DBs</option>
                    <option value="Cloud K8s Admin">Cloud K8s Admin</option>
                    <option value="Core Ingress Bastion">Core Ingress Bastion</option>
                    <option value="SecOps Vault">SecOps Vault</option>
                    <option value="SCADA OT Core">SCADA OT Core</option>
                    <option value="Agentic AI Enclave">Agentic AI Enclave</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-200 font-semibold mb-1">Cryptographic Transport</label>
                  <select
                    value={builderCrypto}
                    onChange={(e) => setBuilderCrypto(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 cursor-pointer"
                  >
                    <option value="SPIFFE SVID + ML-KEM-768 WireGuard">SPIFFE SVID + ML-KEM-768 WireGuard</option>
                    <option value="WireGuard + ML-KEM-1024 Hybrid">WireGuard + ML-KEM-1024 Hybrid</option>
                    <option value="kTLS 1.3 + ML-DSA-65 mTLS">kTLS 1.3 + ML-DSA-65 mTLS</option>
                    <option value="OAuth 2.1 PKCE + DPoP + SHA-256 Pin">OAuth 2.1 PKCE + DPoP + SHA-256 Pin</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-200 font-semibold mb-1">SVID Rotation TTL</label>
                  <select
                    value={builderSvidTtl}
                    onChange={(e) => setBuilderSvidTtl(Number(e.target.value))}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono cursor-pointer"
                  >
                    <option value={5}>5 Minutes (High-Sensitivity)</option>
                    <option value={15}>15 Minutes (Recommended)</option>
                    <option value={30}>30 Minutes (Standard)</option>
                    <option value={60}>60 Minutes (Edge / Air-Gap)</option>
                  </select>
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-slate-200 font-semibold">Auto-Quarantine Trust Threshold</label>
                  <span className="font-mono font-bold text-cyan-300 tabular-nums">{builderThreshold} / 100</span>
                </div>
                <input
                  type="range"
                  min={40}
                  max={90}
                  value={builderThreshold}
                  onChange={(e) => setBuilderThreshold(Number(e.target.value))}
                  className="w-full accent-cyan-400 cursor-pointer"
                />
              </div>

              <div className="space-y-2 pt-1">
                <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={builderRequireTpm}
                    onChange={(e) => setBuilderRequireTpm(e.target.checked)}
                    className="rounded accent-cyan-400"
                  />
                  <span>Require Hardware TPM 2.0 / Apple Secure Enclave Quote</span>
                </label>
                <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={builderRequireDiskEnc}
                    onChange={(e) => setBuilderRequireDiskEnc(e.target.checked)}
                    className="rounded accent-cyan-400"
                  />
                  <span>Require Full-Disk Encryption (LUKS2 / BitLocker / FileVault)</span>
                </label>
                <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={builderFailClosed}
                    onChange={(e) => setBuilderFailClosed(e.target.checked)}
                    className="rounded accent-cyan-400"
                  />
                  <span>Fail-Closed Network Isolation on Control-Plane Loss or Posture Drift</span>
                </label>
              </div>
            </div>

            <button
              type="submit"
              className="w-full py-2.5 px-4 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold text-xs inline-flex items-center justify-center gap-2 transition-colors cursor-pointer"
            >
              <ShieldCheck className="w-4 h-4 shrink-0" />
              <span>Deploy Zero Trust Agent to Live Fleet</span>
            </button>
          </form>

          {/* Right: Live Manifest & Bootstrap Output */}
          <div className="xl:col-span-7 space-y-4">
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-bold text-white">Synthesized Agent Policy Manifest (YAML)</h3>
                  <p className="text-xs font-mono text-slate-400">{generatedAgentConfig.spiffe}</p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleCopyText('yaml', generatedAgentConfig.yamlManifest)}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-850 hover:bg-slate-800 border border-slate-700 text-slate-100 text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    {copiedKey === 'yaml' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-cyan-400" />}
                    <span>{copiedKey === 'yaml' ? 'Copied' : 'Copy YAML'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadManifest}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-850 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Download .yaml</span>
                  </button>
                </div>
              </div>
              <pre className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 overflow-x-auto leading-relaxed">
                {generatedAgentConfig.yamlManifest}
              </pre>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-bold text-white">One-Line OS Bootstrap Installer ({builderRuntime})</h3>
                <button
                  type="button"
                  onClick={() => handleCopyText('boot', generatedAgentConfig.bootstrapScript)}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-850 hover:bg-slate-800 border border-slate-700 text-slate-100 text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer"
                >
                  {copiedKey === 'boot' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-cyan-400" />}
                  <span>{copiedKey === 'boot' ? 'Copied' : 'Copy Installer'}</span>
                </button>
              </div>
              <pre className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-emerald-300 overflow-x-auto leading-relaxed">
                {generatedAgentConfig.bootstrapScript}
              </pre>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: NIST SP 800-207 ARCHITECTURE & EXPORT */}
      {activeTab === 'architecture' && (
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-slate-800 pb-4">
            <div className="space-y-1">
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Lock className="w-4 h-4 text-cyan-400" />
                <span>Zero Trust Agent Control &amp; Enforcement Topology (NIST SP 800-207)</span>
              </h2>
              <p className="text-xs text-slate-300">
                Exportable architecture diagram showing continuous hardware attestation, short-lived SPIFFE/SPIRE SVID issuance, real-time PDP trust scoring, and multi-OS fail-closed PEP quarantine.
              </p>
            </div>
            <DiagramExportButtons
              svgRef={archSvgRef}
              filenameBase="aegiscore_zero_trust_agents_architecture"
              svgBackground="#030712"
              svgTitle="AegisCore Zero Trust Agents Architecture (NIST SP 800-207)"
              compact
              testIdPrefix="zt-agents-arch-export"
              getArchimateModel={getArchimateSpec}
            />
          </div>

          <svg
            ref={archSvgRef}
            viewBox="0 0 920 210"
            className="w-full h-auto"
            role="img"
            aria-label="Zero Trust Agents NIST SP 800-207 control plane and local PEP architecture diagram"
          >
            <rect x="2" y="2" width="916" height="206" rx="12" fill="#030712" stroke="#27364f" strokeWidth="1.5" />

            {/* Flow Arrows */}
            <line x1="224" y1="105" x2="254" y2="105" stroke="#22d3ee" strokeWidth="2" />
            <polygon points="254,100 264,105 254,110" fill="#22d3ee" />
            <line x1="464" y1="105" x2="494" y2="105" stroke="#34d399" strokeWidth="2" />
            <polygon points="494,100 504,105 494,110" fill="#34d399" />
            <line x1="694" y1="105" x2="724" y2="105" stroke="#fbbf24" strokeWidth="2" />
            <polygon points="724,100 734,105 724,110" fill="#fbbf24" />

            {/* Node 1 */}
            <rect x="24" y="42" width="200" height="126" rx="10" fill="#0d1526" stroke="#22d3ee" strokeWidth="1.5" />
            <text x="40" y="68" fill="#67e8f9" fontSize="11" fontWeight="700" fontFamily="monospace">01 · LOCAL PEP AGENTS</text>
            <text x="40" y="90" fill="#f8fafc" fontSize="13" fontWeight="700">Multi-OS Zero Trust</text>
            <text x="40" y="110" fill="#cbd5e1" fontSize="10.5" fontFamily="monospace">Linux eBPF · OpenBSD PF</text>
            <text x="40" y="126" fill="#cbd5e1" fontSize="10.5" fontFamily="monospace">FreeBSD IPFW · Win WFP</text>
            <text x="40" y="142" fill="#cbd5e1" fontSize="10.5" fontFamily="monospace">macOS · K8s · OT · MCP</text>
            <text x="40" y="158" fill="#34d399" fontSize="10" fontFamily="monospace">{metrics.total} Active Agents</text>

            {/* Node 2 */}
            <rect x="264" y="42" width="200" height="126" rx="10" fill="#0d1526" stroke="#34d399" strokeWidth="1.5" />
            <text x="280" y="68" fill="#6ee7b7" fontSize="11" fontWeight="700" fontFamily="monospace">02 · IDENTITY &amp; TPM CA</text>
            <text x="280" y="90" fill="#f8fafc" fontSize="13" fontWeight="700">SPIFFE / SPIRE + PQC</text>
            <text x="280" y="110" fill="#cbd5e1" fontSize="10.5" fontFamily="monospace">TPM 2.0 PCR-0/7 Quotes</text>
            <text x="280" y="126" fill="#cbd5e1" fontSize="10.5" fontFamily="monospace">5–15m X.509 SVID TTL</text>
            <text x="280" y="142" fill="#cbd5e1" fontSize="10.5" fontFamily="monospace">ML-KEM-768 / ML-DSA-65</text>
            <text x="280" y="158" fill="#67e8f9" fontSize="10" fontFamily="monospace">{metrics.tpmRate}% Hardware Verified</text>

            {/* Node 3 */}
            <rect x="504" y="42" width="190" height="126" rx="10" fill="#0d1526" stroke="#fbbf24" strokeWidth="1.5" />
            <text x="520" y="68" fill="#fcd34d" fontSize="11" fontWeight="700" fontFamily="monospace">03 · TRUST PDP ENGINE</text>
            <text x="520" y="90" fill="#f8fafc" fontSize="13" fontWeight="700">Continuous Scoring</text>
            <text x="520" y="110" fill="#cbd5e1" fontSize="10.5" fontFamily="monospace">30s Posture Re-Eval</text>
            <text x="520" y="126" fill="#cbd5e1" fontSize="10.5" fontFamily="monospace">EDR &amp; IMA Integrity</text>
            <text x="520" y="142" fill="#cbd5e1" fontSize="10.5" fontFamily="monospace">FIDO2 Step-Up Gate</text>
            <text x="520" y="158" fill="#fcd34d" fontSize="10" fontFamily="monospace">Mean Trust: {metrics.avgTrust}/100</text>

            {/* Node 4 */}
            <rect x="734" y="42" width="164" height="126" rx="10" fill="#0d1526" stroke="#a78bfa" strokeWidth="1.5" />
            <text x="748" y="68" fill="#c4b5fd" fontSize="11" fontWeight="700" fontFamily="monospace">04 · ENCLAVE MESH</text>
            <text x="748" y="90" fill="#f8fafc" fontSize="13" fontWeight="700">Fail-Closed Action</text>
            <text x="748" y="110" fill="#cbd5e1" fontSize="10.5" fontFamily="monospace">Permit Least-Priv</text>
            <text x="748" y="126" fill="#cbd5e1" fontSize="10.5" fontFamily="monospace">Microseg Isolate</text>
            <text x="748" y="142" fill="#cbd5e1" fontSize="10.5" fontFamily="monospace">SOAR Quarantine</text>
            <text x="748" y="158" fill="#c4b5fd" fontSize="10" fontFamily="monospace">Zero-Implicit-Trust</text>
          </svg>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2 text-xs">
            <div className="p-4 rounded-xl bg-slate-950/70 border border-slate-800 space-y-1.5">
              <div className="font-semibold text-cyan-300 flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5" />
                <span>Zero Standing Credentials</span>
              </div>
              <p className="text-slate-300 leading-relaxed">
                Agents never hold static API keys or long-lived certificates. Workload identity is minted dynamically via SPIFFE/SPIRE X.509 SVIDs and OAuth 2.1 DPoP tokens rotating every 5–15 minutes.
              </p>
            </div>
            <div className="p-4 rounded-xl bg-slate-950/70 border border-slate-800 space-y-1.5">
              <div className="font-semibold text-emerald-300 flex items-center gap-1.5">
                <Fingerprint className="w-3.5 h-3.5" />
                <span>Hardware-Rooted Continuous Attestation</span>
              </div>
              <p className="text-slate-300 leading-relaxed">
                Every 30 seconds each agent re-signs TPM 2.0 PCR-0/PCR-7 or Apple Secure Enclave quotes alongside kernel IMA integrity and disk encryption posture before renewing tunnel leases.
              </p>
            </div>
            <div className="p-4 rounded-xl bg-slate-950/70 border border-slate-800 space-y-1.5">
              <div className="font-semibold text-amber-300 flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>Deterministic Fail-Closed Isolation</span>
              </div>
              <p className="text-slate-300 leading-relaxed">
                If trust drops below threshold or control-plane heartbeats vanish, local OS packet filters (PF, IPFW, eBPF/nftables, WFP) atomically enforce deny-all while preserving signed forensic telemetry.
              </p>
            </div>
          </div>
        </section>
      )}
    </div>
  );
};
