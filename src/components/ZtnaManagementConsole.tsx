import React, { useState, useMemo } from 'react';
import { 
  ShieldCheck, 
  Lock, 
  Key, 
  Users, 
  Cpu, 
  Terminal, 
  CheckCircle2, 
  AlertTriangle, 
  RefreshCw, 
  Plus, 
  Search, 
  Filter, 
  Activity, 
  Clock, 
  Laptop, 
  Globe, 
  Layers, 
  ArrowRight, 
  Play, 
  Trash2, 
  X, 
  Check, 
  ShieldAlert, 
  Zap, 
  Download,
  Fingerprint,
  Radio,
  Sliders,
  ExternalLink,
  ChevronDown,
  ChevronRight,
  Database,
  Share2,
  Archive
} from 'lucide-react';
import { FirewallNode, EdrSensor, TelemetryEvent } from '../types/security';
import { IamPamGovernanceConsole } from './IamPamGovernanceConsole';
import { WireGuardPgpOAuthModule } from './WireGuardPgpOAuthModule';
import { ZtnaPqcTelemetrySuite } from './ZtnaPqcTelemetrySuite';
import { CloudZeroTrustBestPracticesPanel } from './CloudZeroTrustBestPracticesPanel';
import { ZtnaMicrosegmentationRuleBuilder } from './ZtnaMicrosegmentationRuleBuilder';
import { ZtnaMtlsEncryptionPolicyPanel } from './ZtnaMtlsEncryptionPolicyPanel';
import { QuantumResistantTunnelMonitor } from './QuantumResistantTunnelMonitor';
import { PqcTunnelLatencyGaugeD3 } from './PqcTunnelLatencyGaugeD3';
import { PqcRechartsTelemetrySuite } from './PqcRechartsTelemetrySuite';
import { ZtnaTrustPathVisualizerD3 } from './ZtnaTrustPathVisualizerD3';
import { AutomatedZtnaPolicyAuditor } from './AutomatedZtnaPolicyAuditor';
import { ZtnaDeviceHealthDrawer } from './ZtnaDeviceHealthDrawer';
import { ZeroTrustAgentsHub } from './ZeroTrustAgentsHub';
import {
  ZtnaBehavioralAutoAdjustPanel,
  PolicyAutoAdjustmentEvent,
} from './ZtnaBehavioralAutoAdjustPanel';

// ZTNA Policy Interface
export interface ZtnaAccessPolicy {
  id: string;
  name: string;
  enclave: 'SCADA OT Core' | 'Production DBs' | 'Cloud K8s Admin' | 'Core Ingress Bastion' | 'SecOps Vault' | 'Engineering DMZ';
  roleOrGroup: string;
  targetResource: string;
  protocolPorts: string;
  enforcementEngine: 'OpenBSD PF + WireGuard' | 'Linux eBPF / XDP' | 'Palo Alto GlobalProtect' | 'FortiGate ZTNA Proxy' | 'Hirschmann Industrial SDP';
  postureRequirements: {
    tpmAttestationRequired: boolean;
    diskEncryptionRequired: boolean;
    maxEdrAnomalyScore: number;
    allowedGeoRegions: string[];
    requireCleanDarkWebProfile: boolean;
  };
  reEvaluationIntervalSec: number;
  action: 'PERMIT_CONTINUOUS' | 'STEP_UP_MFA' | 'ISOLATE_QUARANTINE' | 'AUDIT_LOG';
  status: 'ACTIVE' | 'AUDIT_MODE' | 'DISABLED';
  hitCount24h: number;
  lastEvaluated: string;
}

// ZTNA Active Session Interface
export interface ZtnaLiveSession {
  sessionId: string;
  userEmail: string;
  displayName: string;
  department: string;
  enclave: string;
  targetApp: string;
  clientIp: string;
  geoCountry: string;
  deviceId: string;
  deviceOs: string;
  postureState: {
    tpmVerified: boolean;
    diskEncrypted: boolean;
    edrActive: boolean;
    edrAnomalyScore: number;
    knownCvesCount: number;
  };
  trustScore: number; // 0 - 100
  sessionStatus: 'AUTHENTICATED' | 'STEP_UP_REQUIRED' | 'POSTURE_DRIFT' | 'QUARANTINED';
  tunnelEncryption: string;
  connectedSince: string;
  bytesTransferred: string;
}

// SDP Connector Interface
export interface SdpConnectorGateway {
  id: string;
  name: string;
  platform: string;
  ip: string;
  status: 'ONLINE' | 'OPTIMAL' | 'DEGRADED';
  activeTunnels: number;
  throughputMbps: number;
  latencyMs: number;
  pqcCipherSuite: string;
  lastHealthCheck: string;
}

// Mock Initial ZTNA Policies
export const INITIAL_ZTNA_POLICIES: ZtnaAccessPolicy[] = [
  {
    id: 'ZTNA-POL-01',
    name: 'SCADA Level 2 OT Engineering Tunnel',
    enclave: 'SCADA OT Core',
    roleOrGroup: 'Role: Industrial OT Lead & Field Automation',
    targetResource: 'Siemens S7 PLC & Modbus Gateways (10.240.12.0/24)',
    protocolPorts: 'TCP/502 (Modbus), TCP/102 (S7comm)',
    enforcementEngine: 'Hirschmann Industrial SDP',
    postureRequirements: {
      tpmAttestationRequired: true,
      diskEncryptionRequired: true,
      maxEdrAnomalyScore: 15,
      allowedGeoRegions: ['DE', 'NL', 'US'],
      requireCleanDarkWebProfile: true
    },
    reEvaluationIntervalSec: 30,
    action: 'PERMIT_CONTINUOUS',
    status: 'ACTIVE',
    hitCount24h: 3410,
    lastEvaluated: '12 seconds ago'
  },
  {
    id: 'ZTNA-POL-02',
    name: 'Production Core Database Least-Privilege Socket',
    enclave: 'Production DBs',
    roleOrGroup: 'Group: Core DB Administrators (DBA)',
    targetResource: 'PostgreSQL Cluster db-core-cluster-01.internal',
    protocolPorts: 'TCP/5432 (TLS 1.3 + Client Cert)',
    enforcementEngine: 'OpenBSD PF + WireGuard',
    postureRequirements: {
      tpmAttestationRequired: true,
      diskEncryptionRequired: true,
      maxEdrAnomalyScore: 20,
      allowedGeoRegions: ['US', 'EU', 'GB'],
      requireCleanDarkWebProfile: true
    },
    reEvaluationIntervalSec: 60,
    action: 'PERMIT_CONTINUOUS',
    status: 'ACTIVE',
    hitCount24h: 8940,
    lastEvaluated: '4 seconds ago'
  },
  {
    id: 'ZTNA-POL-03',
    name: 'Cloud Kubernetes Edge API Bastion Access',
    enclave: 'Cloud K8s Admin',
    roleOrGroup: 'Role: SRE Infrastructure Platform Engineers',
    targetResource: 'k8s-master-api.enclave-cloud.corp:6443',
    protocolPorts: 'TCP/6443 (Mutual TLS)',
    enforcementEngine: 'Linux eBPF / XDP',
    postureRequirements: {
      tpmAttestationRequired: true,
      diskEncryptionRequired: true,
      maxEdrAnomalyScore: 25,
      allowedGeoRegions: ['US', 'DE', 'GB', 'SG'],
      requireCleanDarkWebProfile: true
    },
    reEvaluationIntervalSec: 60,
    action: 'PERMIT_CONTINUOUS',
    status: 'ACTIVE',
    hitCount24h: 12400,
    lastEvaluated: '18 seconds ago'
  },
  {
    id: 'ZTNA-POL-04',
    name: 'SecOps Autonomous Incident Response Vault',
    enclave: 'SecOps Vault',
    roleOrGroup: 'Group: Tier-3 SOC Incident Commanders',
    targetResource: 'AegisCore Sovereign Vault & HSM Keystore',
    protocolPorts: 'TCP/8443 (FIDO2 Hardware WebAuthn)',
    enforcementEngine: 'Palo Alto GlobalProtect',
    postureRequirements: {
      tpmAttestationRequired: true,
      diskEncryptionRequired: true,
      maxEdrAnomalyScore: 10,
      allowedGeoRegions: ['US', 'DE'],
      requireCleanDarkWebProfile: true
    },
    reEvaluationIntervalSec: 15,
    action: 'STEP_UP_MFA',
    status: 'ACTIVE',
    hitCount24h: 1820,
    lastEvaluated: '2 minutes ago'
  },
  {
    id: 'ZTNA-POL-05',
    name: 'Third-Party Contractor Engineering DMZ Access',
    enclave: 'Engineering DMZ',
    roleOrGroup: 'Role: External Vendor Integration Contractors',
    targetResource: 'Vendor Staging Jumpbox (10.100.4.0/28)',
    protocolPorts: 'TCP/2222 (Audited SSH Bastion)',
    enforcementEngine: 'FortiGate ZTNA Proxy',
    postureRequirements: {
      tpmAttestationRequired: true,
      diskEncryptionRequired: true,
      maxEdrAnomalyScore: 30,
      allowedGeoRegions: ['US', 'DE', 'FR', 'SG'],
      requireCleanDarkWebProfile: true
    },
    reEvaluationIntervalSec: 45,
    action: 'STEP_UP_MFA',
    status: 'ACTIVE',
    hitCount24h: 620,
    lastEvaluated: '8 minutes ago'
  },
  {
    id: 'ZTNA-POL-06',
    name: 'Rogue Bastion & Unverified Posture Isolation Rule',
    enclave: 'Core Ingress Bastion',
    roleOrGroup: 'Any Identity exhibiting posture drift or high EDR delta',
    targetResource: 'All Subnets (0.0.0.0/0)',
    protocolPorts: 'All Protocols',
    enforcementEngine: 'OpenBSD PF + WireGuard',
    postureRequirements: {
      tpmAttestationRequired: true,
      diskEncryptionRequired: true,
      maxEdrAnomalyScore: 40,
      allowedGeoRegions: ['ALL'],
      requireCleanDarkWebProfile: false
    },
    reEvaluationIntervalSec: 10,
    action: 'ISOLATE_QUARANTINE',
    status: 'ACTIVE',
    hitCount24h: 18,
    lastEvaluated: '1 minute ago'
  }
];

// Mock Initial ZTNA Live Sessions
export const INITIAL_ZTNA_SESSIONS: ZtnaLiveSession[] = [
  {
    sessionId: 'ZTNA-SES-9912',
    userEmail: 'secadmin_jchen@aegiscore.internal',
    displayName: 'J. Chen (SecOps Lead)',
    department: 'Enterprise Security Architecture',
    enclave: 'Production DBs',
    targetApp: 'PostgreSQL DB Core (db-core-cluster-01)',
    clientIp: '198.51.100.42',
    geoCountry: 'United States (Ashburn Hub)',
    deviceId: 'HOST-MAC-M3-CORP-01',
    deviceOs: 'macOS Sonoma 14.5 (Hardware Enclave)',
    postureState: {
      tpmVerified: true,
      diskEncrypted: true,
      edrActive: true,
      edrAnomalyScore: 8,
      knownCvesCount: 0
    },
    trustScore: 98,
    sessionStatus: 'AUTHENTICATED',
    tunnelEncryption: 'WireGuard + ML-KEM-768 (Lattice PQC)',
    connectedSince: '48 minutes ago',
    bytesTransferred: '142.4 MB'
  },
  {
    sessionId: 'ZTNA-SES-9908',
    userEmail: 'm.kovacs@ot-operations.internal',
    displayName: 'M. Kovacs (Senior OT Systems Engineer)',
    department: 'Industrial SCADA Automation',
    enclave: 'SCADA OT Core',
    targetApp: 'Siemens S7-1500 PLC Gateway & SCALANCE',
    clientIp: '185.190.141.15',
    geoCountry: 'Germany (Frankfurt Hub)',
    deviceId: 'RUGGED-PANASONIC-OT-04',
    deviceOs: 'Windows 11 Enterprise LTSC (TPM 2.0)',
    postureState: {
      tpmVerified: true,
      diskEncrypted: true,
      edrActive: true,
      edrAnomalyScore: 12,
      knownCvesCount: 0
    },
    trustScore: 95,
    sessionStatus: 'AUTHENTICATED',
    tunnelEncryption: 'Hirschmann PQC Diode (ML-KEM-768)',
    connectedSince: '1 hour 12 min ago',
    bytesTransferred: '28.9 MB'
  },
  {
    sessionId: 'ZTNA-SES-9894',
    userEmail: 'd.alvarez@aegiscore.internal',
    displayName: 'D. Alvarez (Cloud Architect)',
    department: 'Platform SRE Infrastructure',
    enclave: 'Cloud K8s Admin',
    targetApp: 'Kubernetes Cluster Control Plane (k8s-master-01)',
    clientIp: '194.26.29.50',
    geoCountry: 'Netherlands (Amsterdam Interchange)',
    deviceId: 'DELL-XPS-DEV-09',
    deviceOs: 'Ubuntu 24.04 LTS (LUKS Encrypted)',
    postureState: {
      tpmVerified: true,
      diskEncrypted: true,
      edrActive: true,
      edrAnomalyScore: 18,
      knownCvesCount: 0
    },
    trustScore: 91,
    sessionStatus: 'AUTHENTICATED',
    tunnelEncryption: 'Linux eBPF XDP + WireGuard (ChaCha20)',
    connectedSince: '2 hours 5 min ago',
    bytesTransferred: '412.1 MB'
  },
  {
    sessionId: 'ZTNA-SES-9881',
    userEmail: 'contractor_v.ross@external-partner.com',
    displayName: 'V. Ross (Third-Party SCADA Integrator)',
    department: 'External Contractor (Audit Review)',
    enclave: 'Engineering DMZ',
    targetApp: 'Vendor Staging Jumpbox (Port 2222)',
    clientIp: '203.0.113.77',
    geoCountry: 'Singapore (Jurong Node)',
    deviceId: 'LENOVO-THINKPAD-EXT-88',
    deviceOs: 'Windows 10 Pro (BitLocker Active)',
    postureState: {
      tpmVerified: true,
      diskEncrypted: true,
      edrActive: false, // EDR missing
      edrAnomalyScore: 42,
      knownCvesCount: 2
    },
    trustScore: 61,
    sessionStatus: 'STEP_UP_REQUIRED',
    tunnelEncryption: 'FortiOS SSL-ZTNA (TLS 1.3)',
    connectedSince: '14 minutes ago',
    bytesTransferred: '4.2 MB'
  },
  {
    sessionId: 'ZTNA-SES-9870',
    userEmail: 'stale_contractor_test@untrusted.org',
    displayName: 'Unverified Remote Endpoint (Beacon Drift)',
    department: 'Unknown Subnet Demarcation',
    enclave: 'Core Ingress Bastion',
    targetApp: 'Unauthorized Internal Probe Sweep',
    clientIp: '185.220.101.5',
    geoCountry: 'Tor Fast-Flux Exit (Unrecognized ASN)',
    deviceId: 'ROGUE-HOST-0x491',
    deviceOs: 'Unknown Linux Kernel (Hash mismatch)',
    postureState: {
      tpmVerified: false,
      diskEncrypted: false,
      edrActive: false,
      edrAnomalyScore: 94,
      knownCvesCount: 5
    },
    trustScore: 12,
    sessionStatus: 'QUARANTINED',
    tunnelEncryption: 'BLOCKED_BY_POLICY',
    connectedSince: '3 minutes ago',
    bytesTransferred: '0.1 MB'
  }
];

// SDP Connector Gateways
export const SDP_CONNECTOR_GATEWAYS: SdpConnectorGateway[] = [
  {
    id: 'sdp-conn-openbsd',
    name: 'OpenBSD WireGuard Zero-Trust Gateway',
    platform: 'OpenBSD 7.6 (wg0 + pfctl)',
    ip: '198.51.100.1',
    status: 'OPTIMAL',
    activeTunnels: 18,
    throughputMbps: 840,
    latencyMs: 1.4,
    pqcCipherSuite: 'ML-KEM-768 + Curve25519-ChaCha20',
    lastHealthCheck: '5s ago'
  },
  {
    id: 'sdp-conn-linux-ebpf',
    name: 'Linux Edge eBPF/XDP Microsegmentation Node',
    platform: 'Ubuntu 24.04 (Kernel 6.8 + XDP)',
    ip: '198.51.100.2',
    status: 'OPTIMAL',
    activeTunnels: 24,
    throughputMbps: 1420,
    latencyMs: 0.8,
    pqcCipherSuite: 'eBPF Map Pinning + AES-256-GCM',
    lastHealthCheck: '2s ago'
  },
  {
    id: 'sdp-conn-paloalto',
    name: 'Palo Alto PA-5450 GlobalProtect Enclave',
    platform: 'PAN-OS 11.1 (Hardware DAG)',
    ip: '198.51.100.3',
    status: 'OPTIMAL',
    activeTunnels: 12,
    throughputMbps: 680,
    latencyMs: 2.1,
    pqcCipherSuite: 'FIPS 140-3 Suite B + Hybrid PQC',
    lastHealthCheck: '8s ago'
  },
  {
    id: 'sdp-conn-fortigate',
    name: 'FortiGate 70F Rugged ZTNA Proxy',
    platform: 'FortiOS 7.4.3 (ZTNA Agentless)',
    ip: '198.51.100.4',
    status: 'OPTIMAL',
    activeTunnels: 6,
    throughputMbps: 340,
    latencyMs: 2.8,
    pqcCipherSuite: 'TLS 1.3 ML-KEM Hybrid',
    lastHealthCheck: '10s ago'
  },
  {
    id: 'sdp-conn-tofino',
    name: 'Hirschmann Tofino Industrial ICS Diode',
    platform: 'Tofino Security OS 3.4',
    ip: '10.240.12.1',
    status: 'OPTIMAL',
    activeTunnels: 4,
    throughputMbps: 120,
    latencyMs: 1.2,
    pqcCipherSuite: 'Hardware Diode PQC (ML-KEM-768)',
    lastHealthCheck: '3s ago'
  }
];

interface ZtnaManagementConsoleProps {
  firewalls?: FirewallNode[];
  edrSensors?: EdrSensor[];
  onOpenComplianceArtifacts?: () => void;
}

export const ZtnaManagementConsole: React.FC<ZtnaManagementConsoleProps> = ({
  firewalls = [],
  edrSensors = [],
  onOpenComplianceArtifacts,
}) => {
  // Navigation sub-tab
  const [activeSubTab, setActiveSubTab] = useState<'policies' | 'sessions' | 'simulator' | 'connectors' | 'iam_pam' | 'wireguard_pgp_oauth' | 'zt_agents'>('policies');

  // Policy state
  const [policies, setPolicies] = useState<ZtnaAccessPolicy[]>(INITIAL_ZTNA_POLICIES);
  const [policySearchQuery, setPolicySearchQuery] = useState('');
  const [selectedEnclaveFilter, setSelectedEnclaveFilter] = useState<string>('ALL');
  const [selectedEngineFilter, setSelectedEngineFilter] = useState<string>('ALL');
  const [isCreatePolicyModalOpen, setIsCreatePolicyModalOpen] = useState(false);

  // New Policy Form State
  const [newPolicyName, setNewPolicyName] = useState('');
  const [newEnclave, setNewEnclave] = useState<ZtnaAccessPolicy['enclave']>('Production DBs');
  const [newRoleOrGroup, setNewRoleOrGroup] = useState('Group: Core SRE Engineers');
  const [newTargetResource, setNewTargetResource] = useState('app-internal.corp:8443');
  const [newPorts, setNewPorts] = useState('TCP/8443');
  const [newEngine, setNewEngine] = useState<ZtnaAccessPolicy['enforcementEngine']>('OpenBSD PF + WireGuard');
  const [newAction, setNewAction] = useState<ZtnaAccessPolicy['action']>('PERMIT_CONTINUOUS');
  const [newRequireTpm, setNewRequireTpm] = useState(true);
  const [newRequireDiskEnc, setNewRequireDiskEnc] = useState(true);
  const [newMaxAnomalyScore, setNewMaxAnomalyScore] = useState(25);
  const [newReEvalInterval, setNewReEvalInterval] = useState(60);

  // Live Sessions State
  const [sessions, setSessions] = useState<ZtnaLiveSession[]>(INITIAL_ZTNA_SESSIONS);
  const [sessionSearchQuery, setSessionSearchQuery] = useState('');
  const [sessionActionNotification, setSessionActionNotification] = useState<string | null>(null);
  const [isDeviceHealthDrawerOpen, setIsDeviceHealthDrawerOpen] = useState(false);
  const [selectedHealthSessionId, setSelectedHealthSessionId] = useState<string | null>(null);

  // Trust Evaluation Simulator State
  const [simPersona, setSimPersona] = useState<'lead_secops' | 'ot_field_tech' | 'remote_contractor' | 'compromised_laptop'>('lead_secops');
  const [simTargetResource, setSimTargetResource] = useState<'scada_plc' | 'core_db' | 'k8s_api'>('core_db');
  const [simTpmAttested, setSimTpmAttested] = useState(true);
  const [simDiskEncrypted, setSimDiskEncrypted] = useState(true);
  const [simEdrAnomalyScore, setSimEdrAnomalyScore] = useState(12);
  const [simGeoRegion, setSimGeoRegion] = useState('US');
  const [simDarkWebClean, setSimDarkWebClean] = useState(true);
  const [simResult, setSimResult] = useState<{
    calculatedTrustScore: number;
    verdict: 'PERMIT_CONTINUOUS' | 'REQUIRE_STEP_UP_MFA' | 'DENY_AND_QUARANTINE';
    matchedRule: string;
    reasoning: string;
    generatedCliCommands: string[];
  } | null>(null);

  // Filtered Policies
  const filteredPolicies = useMemo(() => {
    return policies.filter(p => {
      const matchesSearch = 
        policySearchQuery.trim() === '' ||
        p.id.toLowerCase().includes(policySearchQuery.toLowerCase()) ||
        p.name.toLowerCase().includes(policySearchQuery.toLowerCase()) ||
        p.targetResource.toLowerCase().includes(policySearchQuery.toLowerCase()) ||
        p.roleOrGroup.toLowerCase().includes(policySearchQuery.toLowerCase());

      const matchesEnclave = selectedEnclaveFilter === 'ALL' || p.enclave === selectedEnclaveFilter;
      const matchesEngine = selectedEngineFilter === 'ALL' || p.enforcementEngine === selectedEngineFilter;

      return matchesSearch && matchesEnclave && matchesEngine;
    });
  }, [policies, policySearchQuery, selectedEnclaveFilter, selectedEngineFilter]);

  // Filtered Sessions
  const filteredSessions = useMemo(() => {
    return sessions.filter(s => {
      return (
        sessionSearchQuery.trim() === '' ||
        s.sessionId.toLowerCase().includes(sessionSearchQuery.toLowerCase()) ||
        s.userEmail.toLowerCase().includes(sessionSearchQuery.toLowerCase()) ||
        s.displayName.toLowerCase().includes(sessionSearchQuery.toLowerCase()) ||
        s.targetApp.toLowerCase().includes(sessionSearchQuery.toLowerCase()) ||
        s.clientIp.includes(sessionSearchQuery)
      );
    });
  }, [sessions, sessionSearchQuery]);

  // Handle Policy Toggle
  const handleTogglePolicyStatus = (policyId: string) => {
    setPolicies(prev => prev.map(p => {
      if (p.id === policyId) {
        const nextStatus = p.status === 'ACTIVE' ? 'AUDIT_MODE' : p.status === 'AUDIT_MODE' ? 'DISABLED' : 'ACTIVE';
        return { ...p, status: nextStatus };
      }
      return p;
    }));
  };

  // Handle Session Action
  const handleChallengeMfa = (sessionId: string, userEmail: string) => {
    setSessions(prev => prev.map(s => {
      if (s.sessionId === sessionId) {
        return { ...s, sessionStatus: 'STEP_UP_REQUIRED' };
      }
      return s;
    }));
    setSessionActionNotification(`FIDO2 WebAuthn Step-Up MFA Challenge dispatched to ${userEmail}. Session locked pending biometric attestation.`);
    setTimeout(() => setSessionActionNotification(null), 4000);
  };

  const handleTerminateSession = (sessionId: string, userEmail: string) => {
    setSessions(prev => prev.filter(s => s.sessionId !== sessionId));
    setSessionActionNotification(`Session ${sessionId} for ${userEmail} terminated. WireGuard SDP socket severed.`);
    setTimeout(() => setSessionActionNotification(null), 4000);
  };

  const handleQuarantineDevice = (sessionId: string, clientIp: string, userEmail: string) => {
    setSessions(prev => prev.map(s => {
      if (s.sessionId === sessionId) {
        return { ...s, sessionStatus: 'QUARANTINED', trustScore: 8 };
      }
      return s;
    }));
    setSessionActionNotification(`Device at ${clientIp} (${userEmail}) isolated. Host injected into OpenBSD PF table <ztna_quarantine> & FreeBSD dummynet drop.`);
    setTimeout(() => setSessionActionNotification(null), 5000);
  };

  const handleGrantPeerAccess = (sessionId: string) => {
    const target = sessions.find(s => s.sessionId === sessionId);
    setSessions(prev => prev.map(s => {
      if (s.sessionId === sessionId) {
        return {
          ...s,
          sessionStatus: 'AUTHENTICATED',
          trustScore: Math.max(s.trustScore, 92),
          postureState: {
            ...s.postureState,
            tpmVerified: true,
            diskEncrypted: true,
            edrActive: true,
            edrAnomalyScore: Math.min(s.postureState.edrAnomalyScore, 14),
            knownCvesCount: 0,
          },
        };
      }
      return s;
    }));
    if (target) {
      setSessionActionNotification(`Pre-access posture attested for ${target.displayName} (${target.deviceId}). ZTNA enclave access granted.`);
      setTimeout(() => setSessionActionNotification(null), 4500);
    }
  };

  const handleUpgradeToPqc = (sessionId: string, userEmail: string) => {
    setSessions(prev => prev.map(s => {
      if (s.sessionId === sessionId) {
        return {
          ...s,
          sessionStatus: 'AUTHENTICATED',
          trustScore: Math.max(s.trustScore, 94),
          tunnelEncryption: 'WireGuard + ML-KEM-768 (Lattice PQC)',
          postureState: {
            ...s.postureState,
            tpmVerified: true,
            diskEncrypted: true,
            edrActive: true,
          },
        };
      }
      return s;
    }));
    setSessionActionNotification(`Session ${sessionId} (${userEmail}) upgraded to ML-KEM-768 PQC-hardened tunnel with continuous TPM 2.0 attestation.`);
    setTimeout(() => setSessionActionNotification(null), 4500);
  };

  const handleApplyBehavioralAutoAdjustment = (payload: {
    policyId: string;
    nextAction: ZtnaAccessPolicy['action'];
    nextReEvalSec: number;
    nextMaxAnomalyScore: number;
    sessionId: string;
    nextSessionStatus: ZtnaLiveSession['sessionStatus'];
    nextTrustScore: number;
    notification: string;
  }) => {
    setPolicies((prev) =>
      prev.map((p) =>
        p.id === payload.policyId
          ? {
              ...p,
              action: payload.nextAction,
              reEvaluationIntervalSec: payload.nextReEvalSec,
              status: 'ACTIVE',
              lastEvaluated: 'Just now (Behavioral Auto-Adjust)',
              postureRequirements: {
                ...p.postureRequirements,
                maxEdrAnomalyScore: payload.nextMaxAnomalyScore,
              },
            }
          : p
      )
    );
    setSessions((prev) =>
      prev.map((s) =>
        s.sessionId === payload.sessionId
          ? {
              ...s,
              sessionStatus: payload.nextSessionStatus,
              trustScore: payload.nextTrustScore,
            }
          : s
      )
    );
    setSessionActionNotification(payload.notification);
    setTimeout(() => setSessionActionNotification(null), 5000);
  };

  const handleRollbackBehavioralAdjustment = (event: PolicyAutoAdjustmentEvent) => {
    setPolicies((prev) =>
      prev.map((p) =>
        p.id === event.policyId
          ? {
              ...p,
              action: event.previousAction,
              reEvaluationIntervalSec: event.previousReEvalSec,
              lastEvaluated: 'Rolled back to baseline',
            }
          : p
      )
    );
    setSessions((prev) =>
      prev.map((s) =>
        s.sessionId === event.sessionId
          ? {
              ...s,
              sessionStatus: 'AUTHENTICATED',
              trustScore: Math.max(s.trustScore, 88),
            }
          : s
      )
    );
    setSessionActionNotification(
      `Rolled back ${event.policyId} to ${event.previousAction} (${event.previousReEvalSec}s re-eval) for ${event.userEmail}.`
    );
    setTimeout(() => setSessionActionNotification(null), 4500);
  };

  const handleHardenZtnaPolicy = (policyId: string) => {
    setPolicies(prev => prev.map(p => {
      if (p.id === policyId) {
        return {
          ...p,
          status: 'ACTIVE',
          reEvaluationIntervalSec: Math.min(p.reEvaluationIntervalSec, 30),
          postureRequirements: {
            ...p.postureRequirements,
            tpmAttestationRequired: true,
            diskEncryptionRequired: true,
            requireCleanDarkWebProfile: true,
          },
          lastEvaluated: 'Just hardened',
        };
      }
      return p;
    }));
  };

  // Handle Create Policy
  const handleCreatePolicy = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newPolicyName.trim()) return;

    const newPolicy: ZtnaAccessPolicy = {
      id: `ZTNA-POL-0${policies.length + 1}`,
      name: newPolicyName.trim(),
      enclave: newEnclave,
      roleOrGroup: newRoleOrGroup.trim(),
      targetResource: newTargetResource.trim(),
      protocolPorts: newPorts.trim(),
      enforcementEngine: newEngine,
      postureRequirements: {
        tpmAttestationRequired: newRequireTpm,
        diskEncryptionRequired: newRequireDiskEnc,
        maxEdrAnomalyScore: newMaxAnomalyScore,
        allowedGeoRegions: ['US', 'EU', 'DE'],
        requireCleanDarkWebProfile: true
      },
      reEvaluationIntervalSec: newReEvalInterval,
      action: newAction,
      status: 'ACTIVE',
      hitCount24h: 0,
      lastEvaluated: 'Just now'
    };

    setPolicies([newPolicy, ...policies]);
    setIsCreatePolicyModalOpen(false);
    setNewPolicyName('');
    setSessionActionNotification(`New ZTNA Policy ${newPolicy.id} created and deployed to ${newEngine}.`);
    setTimeout(() => setSessionActionNotification(null), 4000);
  };

  // Run Simulator
  const handleRunSimulation = () => {
    let score = 100;
    if (!simTpmAttested) score -= 35;
    if (!simDiskEncrypted) score -= 25;
    if (simEdrAnomalyScore > 20) score -= (simEdrAnomalyScore - 20) * 1.5;
    if (!simDarkWebClean) score -= 40;
    if (simGeoRegion === 'TOR' || simGeoRegion === 'UNKNOWN') score -= 30;

    score = Math.max(0, Math.min(100, Math.round(score)));

    let verdict: 'PERMIT_CONTINUOUS' | 'REQUIRE_STEP_UP_MFA' | 'DENY_AND_QUARANTINE' = 'PERMIT_CONTINUOUS';
    let reasoning = '';
    let matchedRule = '';
    let cliCommands: string[] = [];

    if (score < 40 || !simTpmAttested || !simDarkWebClean) {
      verdict = 'DENY_AND_QUARANTINE';
      matchedRule = 'ZTNA-POL-06: Rogue Bastion & Unverified Posture Isolation Rule';
      reasoning = `Device trust score collapsed to ${score}/100. Critical posture violation detected: ${!simTpmAttested ? 'Missing hardware TPM 2.0 attestation; ' : ''}${!simDarkWebClean ? 'Active dark-web credential leak found on BreachForums; ' : ''}High EDR behavioral anomaly score (${simEdrAnomalyScore}).`;
      cliCommands = [
        'pfctl -t ztna_quarantine -T add 198.51.100.187/32',
        'pfctl -k 198.51.100.187',
        'bpftool map update name ztna_drop_map key 0x0187 value 0x1',
        'logger -p security.crit "ZTNA: Quarantine enforced for rogue device"'
      ];
    } else if (score < 80 || simEdrAnomalyScore > 25 || simPersona === 'remote_contractor') {
      verdict = 'REQUIRE_STEP_UP_MFA';
      matchedRule = 'ZTNA-POL-04: SecOps & Elevated Risk MFA Step-Up Gate';
      reasoning = `Device posture meets baseline criteria but exhibits trust score degradation (${score}/100). Step-up FIDO2 WebAuthn cryptographic hardware challenge enforced before granting transient micro-tunnel.`;
      cliCommands = [
        'ztna-ctl challenge --session-id SIM-SES-01 --require-fido2',
        'tofino-cli set rule 88 action step-up-mfa timeout 300'
      ];
    } else {
      verdict = 'PERMIT_CONTINUOUS';
      matchedRule = simTargetResource === 'scada_plc' ? 'ZTNA-POL-01: SCADA Level 2 OT Engineering Tunnel' : 'ZTNA-POL-02: Production Core Database Least-Privilege Socket';
      reasoning = `Full compliance attestation verified (Score: ${score}/100). Hardware TPM 2.0 verified, disk encrypted, EDR health nominal, and credential telemetry clean. Least-privilege WireGuard PQC socket authorized.`;
      cliCommands = [
        'wg set wg0 peer <CLIENT_PQC_PUBKEY> allowed-ips 10.200.4.15/32',
        'pfctl -a ztna/active -f /etc/pf.anchors/ztna_session_allow.conf'
      ];
    }

    setSimResult({
      calculatedTrustScore: score,
      verdict,
      matchedRule,
      reasoning,
      generatedCliCommands: cliCommands
    });
  };

  return (
    <div className="space-y-6 font-sans">
      {/* Action Notification Toast */}
      {sessionActionNotification && (
        <div className="p-3 bg-cyan-950 border border-cyan-700/80 rounded-xl text-cyan-200 text-xs font-mono flex items-center justify-between shadow-lg">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>{sessionActionNotification}</span>
          </div>
          <button 
            type="button" 
            onClick={() => setSessionActionNotification(null)}
            className="text-cyan-400 hover:text-cyan-200 p-1"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Header & Executive Title */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <div className="w-7 h-7 rounded-lg bg-cyan-950 border border-cyan-800 text-cyan-400 flex items-center justify-center">
              <Lock className="w-4 h-4" />
            </div>
            <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
              <span>Zero Trust Network Access (ZTNA) Controller</span>
              <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800">
                NIST SP 800-207
              </span>
            </h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Continuous identity-aware authorization, dynamic device posture attestation, and quantum-safe microsegmentation across multi-OS enclaves.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => {
              setSelectedHealthSessionId(null);
              setIsDeviceHealthDrawerOpen(true);
            }}
            className="px-3 py-1.5 text-xs font-semibold text-emerald-200 bg-emerald-950/60 hover:bg-emerald-900/60 border border-emerald-700/80 rounded-lg transition-colors flex items-center gap-1.5 font-mono whitespace-nowrap cursor-pointer"
          >
            <Fingerprint className="w-3.5 h-3.5 text-emerald-400" />
            <span>Device Health Telemetry</span>
            {sessions.some(s => s.sessionStatus !== 'AUTHENTICATED') && (
              <span className="ml-0.5 px-1.5 py-0.2 rounded bg-amber-500/20 border border-amber-500/50 text-amber-300 text-[10px] tabular-nums">
                {sessions.filter(s => s.sessionStatus !== 'AUTHENTICATED').length} Alert
              </span>
            )}
          </button>
          {onOpenComplianceArtifacts && (
            <button
              type="button"
              onClick={onOpenComplianceArtifacts}
              className="px-3 py-1.5 text-xs font-semibold text-cyan-300 bg-slate-900 hover:bg-slate-800 border border-cyan-800 rounded-lg transition-colors flex items-center gap-1.5 font-mono whitespace-nowrap"
            >
              <Archive className="w-3.5 h-3.5" />
              <span>Compliance Artifacts</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => setIsCreatePolicyModalOpen(true)}
            className="px-3.5 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm transition-colors flex items-center gap-1.5 font-mono whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Create ZTNA Policy</span>
          </button>
        </div>
      </div>

      {/* 5-Card Executive Posture Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3 font-mono">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 shadow-md">
          <span className="text-[10px] uppercase text-slate-500 block">Segmented Enclaves</span>
          <div className="text-xl font-bold text-cyan-300 mt-0.5">
            6 Enclaves
          </div>
          <span className="text-[10px] text-slate-400">Purdue L1–L4 &amp; Cloud DB</span>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 shadow-md">
          <span className="text-[10px] uppercase text-purple-400 block flex items-center gap-1">
            <ShieldCheck className="w-3 h-3" />
            <span>Enforced Policies</span>
          </span>
          <div className="text-xl font-bold text-purple-300 mt-0.5">
            {policies.filter(p => p.status === 'ACTIVE').length} Active
          </div>
          <span className="text-[10px] text-slate-400">Default-Deny Model</span>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 shadow-md">
          <span className="text-[10px] uppercase text-blue-400 block flex items-center gap-1">
            <Users className="w-3 h-3" />
            <span>Live Sessions</span>
          </span>
          <div className="text-xl font-bold text-blue-300 mt-0.5">
            {sessions.filter(s => s.sessionStatus === 'AUTHENTICATED').length} Connected
          </div>
          <span className="text-[10px] text-slate-400">Continuous Attestation</span>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 shadow-md">
          <span className="text-[10px] uppercase text-emerald-400 block flex items-center gap-1">
            <Fingerprint className="w-3 h-3" />
            <span>Posture Compliance</span>
          </span>
          <div className="text-xl font-bold text-emerald-300 mt-0.5">
            94.7%
          </div>
          <span className="text-[10px] text-slate-400">TPM 2.0 Attested Root</span>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 shadow-md col-span-2 sm:col-span-1">
          <span className="text-[10px] uppercase text-amber-400 block flex items-center gap-1">
            <Radio className="w-3 h-3" />
            <span>PQC SDP Tunnels</span>
          </span>
          <div className="text-xl font-bold text-amber-300 mt-0.5">
            ML-KEM-768
          </div>
          <span className="text-[10px] text-slate-400">WireGuard + Hybrid Diode</span>
        </div>
      </div>

      {/* Recharts PQC Tunnelling Latency Gauge & Interactive PQC Encryption Heatmap */}
      <PqcRechartsTelemetrySuite />

      {/* D3.js PQC Tunnelling Latency Gauge: ML-KEM-768 vs Standard AES-GCM Overhead & Impact Score */}
      <PqcTunnelLatencyGaugeD3 />

      {/* D3.js Real-Time ZTNA Trust Path Visualizer: Remote Users -> SDP Gateways -> Internal Assets */}
      <ZtnaTrustPathVisualizerD3
        sessions={sessions}
        onChallengeMfa={handleChallengeMfa}
        onQuarantineDevice={handleQuarantineDevice}
        onUpgradeToPqc={handleUpgradeToPqc}
      />

      {/* Automated ZTNA Policy Auditor: NIST SP 800-207 Firewall & ZTNA Allow-All Drift Scanner */}
      <AutomatedZtnaPolicyAuditor
        policies={policies}
        firewalls={firewalls}
        onHardenZtnaPolicy={handleHardenZtnaPolicy}
        onNotify={(msg) => {
          setSessionActionNotification(msg);
          setTimeout(() => setSessionActionNotification(null), 4500);
        }}
      />

      {/* Continuous Behavioral Risk Scoring & ZTNA Policy Auto-Adjustment Engine */}
      <ZtnaBehavioralAutoAdjustPanel
        policies={policies}
        sessions={sessions}
        onApplyAutoAdjustment={handleApplyBehavioralAutoAdjustment}
        onRollbackAdjustment={handleRollbackBehavioralAdjustment}
      />

      {/* Quantum-Safe Downgrade Guard, Active PQC Tunnels Widget & D3.js Latency Overhead Comparison */}
      <ZtnaPqcTelemetrySuite onOpenComplianceArtifacts={onOpenComplianceArtifacts} />

      {/* Sub-Tabs Navigation */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-2 text-xs font-mono">
        <button
          type="button"
          onClick={() => setActiveSubTab('policies')}
          className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors whitespace-nowrap ${
            activeSubTab === 'policies'
              ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800 shadow-sm'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Layers className="w-3.5 h-3.5" />
          <span>Access Policies ({policies.length})</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveSubTab('zt_agents')}
          className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors whitespace-nowrap ${
            activeSubTab === 'zt_agents'
              ? 'bg-emerald-950 text-emerald-300 font-bold border border-emerald-700 shadow-sm'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Cpu className="w-3.5 h-3.5" />
          <span>Zero Trust Agents</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveSubTab('sessions')}
          className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors whitespace-nowrap ${
            activeSubTab === 'sessions'
              ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800 shadow-sm'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Users className="w-3.5 h-3.5" />
          <span>Live Sessions &amp; Posture ({sessions.length})</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveSubTab('simulator')}
          className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors whitespace-nowrap ${
            activeSubTab === 'simulator'
              ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800 shadow-sm'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Sliders className="w-3.5 h-3.5" />
          <span>Trust Simulator &amp; Sandbox</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveSubTab('connectors')}
          className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors whitespace-nowrap ${
            activeSubTab === 'connectors'
              ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800 shadow-sm'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Radio className="w-3.5 h-3.5" />
          <span>SDP Gateways ({SDP_CONNECTOR_GATEWAYS.length})</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveSubTab('iam_pam')}
          className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors whitespace-nowrap ${
            activeSubTab === 'iam_pam'
              ? 'bg-emerald-950 text-emerald-300 font-bold border border-emerald-700 shadow-sm'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Key className="w-3.5 h-3.5" />
          <span>IAM &amp; PAM Governance</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveSubTab('wireguard_pgp_oauth')}
          className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors whitespace-nowrap ${
            activeSubTab === 'wireguard_pgp_oauth'
              ? 'bg-emerald-950 text-emerald-300 font-bold border border-emerald-700 shadow-sm'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Fingerprint className="w-3.5 h-3.5" />
          <span>WireGuard + GnuPG + OAuth</span>
        </button>
      </div>

      {/* SUB-TAB 7: Zero Trust Agents — Continuous Attestation & Local PEP Orchestrator */}
      {activeSubTab === 'zt_agents' && (
        <ZeroTrustAgentsHub
          firewalls={firewalls}
          edrSensors={edrSensors}
          onQuarantineNotice={(msg) => {
            setSessionActionNotification(msg);
            setTimeout(() => setSessionActionNotification(null), 5000);
          }}
        />
      )}

      {/* SUB-TAB 5: IAM & PAM Governance Console */}
      {activeSubTab === 'iam_pam' && <IamPamGovernanceConsole />}

      {/* SUB-TAB 6: GnuPG + WireGuard + OAuth 2.0/OIDC Provisioning */}
      {activeSubTab === 'wireguard_pgp_oauth' && <WireGuardPgpOAuthModule />}

      {/* SUB-TAB 1: Access Policies */}
      {activeSubTab === 'policies' && (
        <div className="space-y-4">
          {/* Filter Toolbar */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
            <div className="relative flex-1 min-w-[220px]">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />
              <input
                type="text"
                placeholder="Search policy name, resource, role, or ID..."
                value={policySearchQuery}
                onChange={(e) => setPolicySearchQuery(e.target.value)}
                className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 placeholder-slate-500 focus:outline-none focus:ring-1 focus:ring-cyan-500 text-xs font-mono"
              />
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              {/* Enclave Filter */}
              <select
                value={selectedEnclaveFilter}
                onChange={(e) => setSelectedEnclaveFilter(e.target.value)}
                className="bg-slate-950 border border-slate-800 text-slate-300 rounded-lg px-2.5 py-1.5 focus:outline-none focus:ring-1 focus:ring-cyan-500 text-xs"
              >
                <option value="ALL">Enclave: All Segments</option>
                <option value="SCADA OT Core">SCADA OT Core</option>
                <option value="Production DBs">Production DBs</option>
                <option value="Cloud K8s Admin">Cloud K8s Admin</option>
                <option value="Core Ingress Bastion">Core Ingress Bastion</option>
                <option value="SecOps Vault">SecOps Vault</option>
                <option value="Engineering DMZ">Engineering DMZ</option>
              </select>

              {/* Engine Filter */}
              <select
                value={selectedEngineFilter}
                onChange={(e) => setSelectedEngineFilter(e.target.value)}
                className="bg-slate-950 border border-slate-800 text-slate-300 rounded-lg px-2.5 py-1.5 focus:outline-none focus:ring-1 focus:ring-cyan-500 text-xs"
              >
                <option value="ALL">Engine: All Multi-OS Gateways</option>
                <option value="OpenBSD PF + WireGuard">OpenBSD PF + WireGuard</option>
                <option value="Linux eBPF / XDP">Linux eBPF / XDP</option>
                <option value="Palo Alto GlobalProtect">Palo Alto GlobalProtect</option>
                <option value="FortiGate ZTNA Proxy">FortiGate ZTNA Proxy</option>
                <option value="Hirschmann Industrial SDP">Hirschmann Industrial SDP</option>
              </select>
            </div>
          </div>

          {/* Policies Table */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-xl text-xs font-mono">
            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="bg-slate-950 border-b border-slate-800 text-[10px] text-slate-400 uppercase tracking-wider">
                  <tr>
                    <th className="px-4 py-3">Policy ID &amp; Name</th>
                    <th className="px-4 py-3">Enclave &amp; Target Resource</th>
                    <th className="px-4 py-3">Subject Role / Identity</th>
                    <th className="px-4 py-3">Continuous Posture Rules</th>
                    <th className="px-4 py-3">Enforcement Engine</th>
                    <th className="px-4 py-3">Action</th>
                    <th className="px-4 py-3 text-right">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {filteredPolicies.map(policy => (
                    <tr key={policy.id} className="hover:bg-slate-850/50 transition-colors">
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <span className="font-bold text-slate-200">{policy.id}</span>
                          <span className="text-[10px] text-slate-400">({policy.reEvaluationIntervalSec}s cycle)</span>
                        </div>
                        <div className="text-slate-300 font-sans font-semibold text-xs mt-0.5">
                          {policy.name}
                        </div>
                        <div className="text-[10px] text-slate-500 mt-0.5">
                          Evaluated: {policy.lastEvaluated} · Hits: {policy.hitCount24h.toLocaleString()}
                        </div>
                      </td>

                      <td className="px-4 py-3">
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-950 border border-slate-800 text-cyan-300">
                          {policy.enclave}
                        </span>
                        <div className="text-slate-300 text-[11px] mt-1 font-semibold">
                          {policy.targetResource}
                        </div>
                        <span className="text-[10px] text-slate-500">
                          Ports: {policy.protocolPorts}
                        </span>
                      </td>

                      <td className="px-4 py-3">
                        <span className="text-slate-200 text-xs font-semibold block">
                          {policy.roleOrGroup}
                        </span>
                      </td>

                      <td className="px-4 py-3 space-y-0.5 text-[10px]">
                        <div className="flex items-center gap-1.5 text-slate-300">
                          <span className={policy.postureRequirements.tpmAttestationRequired ? 'text-emerald-400' : 'text-slate-500'}>
                            {policy.postureRequirements.tpmAttestationRequired ? '✓ TPM 2.0' : '○ TPM Optional'}
                          </span>
                          <span>·</span>
                          <span className={policy.postureRequirements.diskEncryptionRequired ? 'text-emerald-400' : 'text-slate-500'}>
                            {policy.postureRequirements.diskEncryptionRequired ? '✓ Disk Enc' : '○ Unencrypted'}
                          </span>
                        </div>
                        <div className="text-slate-400">
                          Max EDR Anomaly: &lt;{policy.postureRequirements.maxEdrAnomalyScore} · Dark-Web: Clean
                        </div>
                      </td>

                      <td className="px-4 py-3">
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-950 border border-slate-800 text-purple-300">
                          {policy.enforcementEngine}
                        </span>
                      </td>

                      <td className="px-4 py-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                          policy.action === 'PERMIT_CONTINUOUS'
                            ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                            : policy.action === 'STEP_UP_MFA'
                            ? 'bg-amber-950 text-amber-300 border-amber-800'
                            : 'bg-red-950 text-red-300 border-red-800'
                        }`}>
                          {policy.action}
                        </span>
                      </td>

                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={() => handleTogglePolicyStatus(policy.id)}
                          className={`px-2.5 py-1 rounded text-[10px] font-bold transition-colors ${
                            policy.status === 'ACTIVE'
                              ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-800 hover:bg-emerald-900'
                              : policy.status === 'AUDIT_MODE'
                              ? 'bg-amber-950/80 text-amber-300 border border-amber-800 hover:bg-amber-900'
                              : 'bg-slate-800 text-slate-400 hover:bg-slate-700'
                          }`}
                        >
                          {policy.status}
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

      {/* SUB-TAB 2: Live Authenticated Sessions */}
      {activeSubTab === 'sessions' && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 flex items-center justify-between gap-3 text-xs font-mono">
            <div className="relative flex-1 max-w-md">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />
              <input
                type="text"
                placeholder="Search user, device, IP, or application..."
                value={sessionSearchQuery}
                onChange={(e) => setSessionSearchQuery(e.target.value)}
                className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 placeholder-slate-500 focus:outline-none focus:ring-1 focus:ring-cyan-500 text-xs font-mono"
              />
            </div>
            <span className="text-[11px] text-slate-400 font-mono">
              Live Connected Sessions: <strong className="text-cyan-300">{sessions.length}</strong> (Inspected Every 15s)
            </span>
          </div>

          <div className="grid grid-cols-1 gap-3 font-mono text-xs">
            {filteredSessions.map(session => (
              <div 
                key={session.sessionId}
                className={`bg-slate-900 border rounded-xl p-4 shadow-lg transition-all ${
                  session.sessionStatus === 'QUARANTINED'
                    ? 'border-red-800/80 bg-red-950/15 ring-1 ring-red-500/20'
                    : session.sessionStatus === 'STEP_UP_REQUIRED'
                    ? 'border-amber-800/80 bg-amber-950/15'
                    : 'border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800">
                  <div className="flex items-center gap-3">
                    <div className={`w-8 h-8 rounded-lg flex items-center justify-center font-bold text-xs ${
                      session.trustScore >= 80 ? 'bg-emerald-950 border border-emerald-800 text-emerald-300' :
                      session.trustScore >= 50 ? 'bg-amber-950 border border-amber-800 text-amber-300' :
                      'bg-red-950 border border-red-800 text-red-300'
                    }`}>
                      {session.trustScore}
                    </div>

                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-bold text-slate-100 text-sm">{session.displayName}</span>
                        <span className="text-[10px] text-slate-400">({session.userEmail})</span>
                        <span className={`px-2 py-0.2 rounded text-[9px] font-bold uppercase border ${
                          session.sessionStatus === 'AUTHENTICATED'
                            ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                            : session.sessionStatus === 'STEP_UP_REQUIRED'
                            ? 'bg-amber-950 text-amber-300 border-amber-800'
                            : 'bg-red-950 text-red-300 border-red-800'
                        }`}>
                          {session.sessionStatus}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {session.department} · Enclave: <span className="text-cyan-300 font-semibold">{session.enclave}</span>
                      </div>
                    </div>
                  </div>

                  {/* Quick Control Actions */}
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleChallengeMfa(session.sessionId, session.userEmail)}
                      className="px-2.5 py-1 rounded bg-amber-950/80 hover:bg-amber-900 text-amber-300 border border-amber-800 transition-colors flex items-center gap-1 text-[11px]"
                    >
                      <Fingerprint className="w-3 h-3" />
                      <span>Step-Up MFA</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => handleQuarantineDevice(session.sessionId, session.clientIp, session.userEmail)}
                      className="px-2.5 py-1 rounded bg-red-950/80 hover:bg-red-900 text-red-300 border border-red-800 transition-colors flex items-center gap-1 text-[11px]"
                    >
                      <ShieldAlert className="w-3 h-3" />
                      <span>Quarantine</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => handleTerminateSession(session.sessionId, session.userEmail)}
                      className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition-colors flex items-center gap-1 text-[11px]"
                    >
                      <X className="w-3 h-3" />
                      <span>Terminate</span>
                    </button>
                  </div>
                </div>

                {/* Session Posture & Tunnel Vector Grid */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-3 text-[11px]">
                  <div className="bg-slate-950/80 p-2.5 rounded-lg border border-slate-800/80">
                    <span className="text-slate-500 block text-[10px]">TARGET APPLICATION</span>
                    <span className="text-cyan-300 font-semibold truncate block">{session.targetApp}</span>
                    <span className="text-[10px] text-slate-400 mt-0.5 block">{session.bytesTransferred} transferred</span>
                  </div>

                  <div className="bg-slate-950/80 p-2.5 rounded-lg border border-slate-800/80">
                    <span className="text-slate-500 block text-[10px]">CLIENT IP &amp; LOCATION</span>
                    <span className="text-slate-200 font-semibold">{session.clientIp}</span>
                    <span className="text-[10px] text-slate-400 mt-0.5 block truncate">{session.geoCountry}</span>
                  </div>

                  <div className="bg-slate-950/80 p-2.5 rounded-lg border border-slate-800/80">
                    <span className="text-slate-500 block text-[10px]">DEVICE HARDWARE &amp; OS</span>
                    <span className="text-slate-200 font-semibold truncate block">{session.deviceId}</span>
                    <span className="text-[10px] text-slate-400 mt-0.5 block truncate">{session.deviceOs}</span>
                  </div>

                  <div className="bg-slate-950/80 p-2.5 rounded-lg border border-slate-800/80">
                    <span className="text-slate-500 block text-[10px]">SDP PQC TUNNEL CIPHER</span>
                    <span className="text-purple-300 font-semibold truncate block">{session.tunnelEncryption}</span>
                    <span className="text-[10px] text-slate-400 mt-0.5 block">Connected: {session.connectedSince}</span>
                  </div>
                </div>

                {/* Live Posture Vector Indicators */}
                <div className="mt-3 pt-2.5 border-t border-slate-850 flex flex-wrap items-center justify-between gap-2 text-[10px]">
                  <div className="flex flex-wrap items-center gap-3">
                    <span className="text-slate-400 font-semibold">Continuous Posture Vector:</span>
                    <span className={session.postureState.tpmVerified ? 'text-emerald-400 font-bold' : 'text-red-400 font-bold'}>
                      {session.postureState.tpmVerified ? '● TPM 2.0 PASS' : '▲ TPM FAILED'}
                    </span>
                    <span className={session.postureState.diskEncrypted ? 'text-emerald-400 font-bold' : 'text-red-400 font-bold'}>
                      {session.postureState.diskEncrypted ? '● DISK ENCRYPTED' : '▲ DISK UNENCRYPTED'}
                    </span>
                    <span className={session.postureState.edrActive ? 'text-emerald-400 font-bold' : 'text-amber-400 font-bold'}>
                      {session.postureState.edrActive ? '● EDR AGENT HEALTHY' : '▲ EDR MISSING'}
                    </span>
                    <span className="text-slate-400">
                      EDR Anomaly Score: <strong className={session.postureState.edrAnomalyScore > 30 ? 'text-red-400' : 'text-slate-200'}>{session.postureState.edrAnomalyScore}</strong>
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedHealthSessionId(session.sessionId);
                      setIsDeviceHealthDrawerOpen(true);
                    }}
                    className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-cyan-800/80 text-cyan-300 font-semibold flex items-center gap-1 transition-colors cursor-pointer"
                  >
                    <Fingerprint className="w-3 h-3" />
                    <span>Inspect Device Health</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* SUB-TAB 3: Trust Simulator & Sandbox */}
      {activeSubTab === 'simulator' && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-lg space-y-5 font-mono text-xs">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Sliders className="w-4 h-4 text-cyan-400" />
                <span>Zero-Trust Contextual Evaluation Simulator</span>
              </h2>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Simulate real-time access requests against the dynamic zero-trust policy matrix and observe posture verdicts and kernel injection rules.
              </p>
            </div>
            <button
              type="button"
              onClick={handleRunSimulation}
              className="px-4 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold flex items-center gap-1.5 transition-colors shadow-sm self-start sm:self-auto"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              <span>Evaluate Access Request</span>
            </button>
          </div>

          {/* Simulator Inputs Grid */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {/* Persona Preset */}
            <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-2">
              <span className="text-[10px] text-slate-400 uppercase font-bold block">1. Identity &amp; Persona</span>
              <select
                value={simPersona}
                onChange={(e) => {
                  const p = e.target.value as any;
                  setSimPersona(p);
                  if (p === 'lead_secops') {
                    setSimTpmAttested(true);
                    setSimDiskEncrypted(true);
                    setSimEdrAnomalyScore(10);
                    setSimGeoRegion('US');
                    setSimDarkWebClean(true);
                  } else if (p === 'ot_field_tech') {
                    setSimTpmAttested(true);
                    setSimDiskEncrypted(true);
                    setSimEdrAnomalyScore(14);
                    setSimGeoRegion('DE');
                    setSimDarkWebClean(true);
                  } else if (p === 'remote_contractor') {
                    setSimTpmAttested(true);
                    setSimDiskEncrypted(false);
                    setSimEdrAnomalyScore(28);
                    setSimGeoRegion('SG');
                    setSimDarkWebClean(true);
                  } else {
                    setSimTpmAttested(false);
                    setSimDiskEncrypted(false);
                    setSimEdrAnomalyScore(88);
                    setSimGeoRegion('TOR');
                    setSimDarkWebClean(false);
                  }
                }}
                className="w-full bg-slate-900 border border-slate-700 text-slate-200 rounded px-2.5 py-1.5 text-xs"
              >
                <option value="lead_secops">Senior SecOps Lead (J. Chen)</option>
                <option value="ot_field_tech">Senior OT Systems Lead (M. Kovacs)</option>
                <option value="remote_contractor">Third-Party External Contractor</option>
                <option value="compromised_laptop">Compromised Insider / Malware Beacon</option>
              </select>

              <div className="pt-2">
                <span className="text-[10px] text-slate-400 uppercase font-bold block mb-1">Target Enclave / Resource</span>
                <select
                  value={simTargetResource}
                  onChange={(e) => setSimTargetResource(e.target.value as any)}
                  className="w-full bg-slate-900 border border-slate-700 text-cyan-300 rounded px-2.5 py-1.5 text-xs"
                >
                  <option value="core_db">Production Core DB (db-core-cluster-01)</option>
                  <option value="scada_plc">SCADA Level 2 OT (Siemens S7 PLC)</option>
                  <option value="k8s_api">Kubernetes Master API (k8s-master-01)</option>
                </select>
              </div>
            </div>

            {/* Hardware & Posture Controls */}
            <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-2">
              <span className="text-[10px] text-slate-400 uppercase font-bold block">2. Device Posture Vector</span>
              <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                <input
                  type="checkbox"
                  checked={simTpmAttested}
                  onChange={(e) => setSimTpmAttested(e.target.checked)}
                  className="rounded bg-slate-900 border-slate-700 text-cyan-500 focus:ring-0"
                />
                <span>Hardware TPM 2.0 Attested</span>
              </label>

              <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                <input
                  type="checkbox"
                  checked={simDiskEncrypted}
                  onChange={(e) => setSimDiskEncrypted(e.target.checked)}
                  className="rounded bg-slate-900 border-slate-700 text-cyan-500 focus:ring-0"
                />
                <span>BitLocker / LUKS Disk Encrypted</span>
              </label>

              <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                <input
                  type="checkbox"
                  checked={simDarkWebClean}
                  onChange={(e) => setSimDarkWebClean(e.target.checked)}
                  className="rounded bg-slate-900 border-slate-700 text-cyan-500 focus:ring-0"
                />
                <span>Clean Dark-Web Credential Profile</span>
              </label>

              <div className="pt-1">
                <div className="flex items-center justify-between text-[10px] text-slate-400 mb-0.5">
                  <span>EDR Anomaly Score:</span>
                  <span className={simEdrAnomalyScore > 30 ? 'text-red-400 font-bold' : 'text-emerald-400'}>
                    {simEdrAnomalyScore}/100
                  </span>
                </div>
                <input
                  type="range"
                  min="0"
                  max="100"
                  value={simEdrAnomalyScore}
                  onChange={(e) => setSimEdrAnomalyScore(Number(e.target.value))}
                  className="w-full accent-cyan-400"
                />
              </div>
            </div>

            {/* Geo & Location */}
            <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-2">
              <span className="text-[10px] text-slate-400 uppercase font-bold block">3. Geolocation &amp; Network</span>
              <select
                value={simGeoRegion}
                onChange={(e) => setSimGeoRegion(e.target.value)}
                className="w-full bg-slate-900 border border-slate-700 text-slate-200 rounded px-2.5 py-1.5 text-xs"
              >
                <option value="US">United States (Approved Region)</option>
                <option value="DE">Germany (Approved Region)</option>
                <option value="NL">Netherlands (Approved Region)</option>
                <option value="SG">Singapore (Restricted DMZ)</option>
                <option value="TOR">Tor Fast-Flux Relay (Hostile)</option>
                <option value="UNKNOWN">Unregistered ASN (Anomalous)</option>
              </select>

              <div className="pt-2 text-[10px] text-slate-500">
                Continuous evaluation engine recalculates composite posture every 15s using live telemetry.
              </div>
            </div>
          </div>

          {/* Simulation Output Card */}
          {simResult && (
            <div className={`p-4 rounded-xl border space-y-3 ${
              simResult.verdict === 'PERMIT_CONTINUOUS'
                ? 'bg-emerald-950/20 border-emerald-800/80 shadow-md'
                : simResult.verdict === 'REQUIRE_STEP_UP_MFA'
                ? 'bg-amber-950/20 border-amber-800/80 shadow-md'
                : 'bg-red-950/20 border-red-800/80 shadow-md'
            }`}>
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 border-b border-slate-800">
                <div className="flex items-center gap-3">
                  <div className={`w-8 h-8 rounded-lg flex items-center justify-center font-bold text-sm ${
                    simResult.calculatedTrustScore >= 80 ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' :
                    simResult.calculatedTrustScore >= 50 ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                    'bg-red-950 text-red-300 border border-red-800'
                  }`}>
                    {simResult.calculatedTrustScore}
                  </div>
                  <div>
                    <span className="text-xs font-bold uppercase tracking-wider block">
                      Verdict: {simResult.verdict}
                    </span>
                    <span className="text-[10px] text-slate-400">
                      Matched Policy: <strong className="text-cyan-300">{simResult.matchedRule}</strong>
                    </span>
                  </div>
                </div>

                <span className={`px-2.5 py-1 rounded text-xs font-bold ${
                  simResult.verdict === 'PERMIT_CONTINUOUS'
                    ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                    : simResult.verdict === 'REQUIRE_STEP_UP_MFA'
                    ? 'bg-amber-950 text-amber-300 border border-amber-800'
                    : 'bg-red-950 text-red-300 border border-red-800'
                }`}>
                  {simResult.verdict === 'PERMIT_CONTINUOUS' ? '✓ ACCESS AUTHORIZED' :
                   simResult.verdict === 'REQUIRE_STEP_UP_MFA' ? '▲ FIDO2 CHALLENGE ENFORCED' : '✕ TRAFFIC TERMINATED & QUARANTINED'}
                </span>
              </div>

              <p className="text-xs text-slate-200 leading-relaxed">
                {simResult.reasoning}
              </p>

              {/* Generated Multi-OS Kernel CLI Commands */}
              <div className="space-y-1">
                <span className="text-[10px] text-slate-400 font-bold block flex items-center gap-1">
                  <Terminal className="w-3 h-3 text-cyan-400" />
                  <span>AUTONOMOUS KERNEL ENFORCEMENT COMMANDS (OpenBSD PF / eBPF / Tofino):</span>
                </span>
                <pre className="p-2.5 rounded bg-slate-950 border border-slate-800 text-cyan-300 text-[11px] overflow-x-auto leading-relaxed">
                  {simResult.generatedCliCommands.join('\n')}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}

      {/* SUB-TAB 4: SDP Connectors & Gateways */}
      {activeSubTab === 'connectors' && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 font-mono text-xs">
          {SDP_CONNECTOR_GATEWAYS.map(gateway => (
            <div key={gateway.id} className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-lg space-y-3">
              <div className="flex items-center justify-between pb-2 border-b border-slate-800">
                <div>
                  <span className="font-bold text-slate-100 text-xs block">{gateway.name}</span>
                  <span className="text-[10px] text-slate-500">{gateway.platform}</span>
                </div>
                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-950 text-emerald-300 border border-emerald-800">
                  {gateway.status}
                </span>
              </div>

              <div className="space-y-1.5 text-[11px]">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Connector IP:</span>
                  <span className="text-cyan-300 font-semibold">{gateway.ip}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Active PQC Tunnels:</span>
                  <span className="text-slate-200 font-semibold">{gateway.activeTunnels} active sockets</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Throughput:</span>
                  <span className="text-slate-200 font-semibold">{gateway.throughputMbps} Mbps</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Handshake Latency:</span>
                  <span className="text-emerald-400 font-semibold">{gateway.latencyMs} ms</span>
                </div>
                <div className="flex items-center justify-between pt-1 border-t border-slate-850">
                  <span className="text-slate-500">PQC Cipher:</span>
                  <span className="text-purple-300 font-semibold text-[10px] truncate max-w-[160px]">{gateway.pqcCipherSuite}</span>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* QUANTUM-RESISTANT TUNNEL MONITOR (ML-KEM-768 BACKBONE LATENCY · THROUGHPUT · HANDSHAKE BOTTLENECKS) */}
      <QuantumResistantTunnelMonitor />

      {/* mTLS & ENCRYPTION POLICY CONFIGURATION PANEL (PER-MICROSERVICE ENFORCEMENT & CERT EXPIRY) */}
      <ZtnaMtlsEncryptionPolicyPanel />

      {/* ZTNA MICRO-SEGMENTATION RULE BUILDER (NFTABLES / PF / IDENTITY PROXY) */}
      <ZtnaMicrosegmentationRuleBuilder />

      {/* ZTNA & ZERO TRUST CLOUD SECURITY / CLOUD NETWORK SECURITY BEST PRACTICES */}
      <CloudZeroTrustBestPracticesPanel />

      {/* CREATE ZTNA POLICY MODAL */}
      {isCreatePolicyModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto">
          <div className="bg-slate-900 border border-slate-800 rounded-xl max-w-lg w-full p-5 space-y-4 font-mono text-xs shadow-2xl">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <Lock className="w-4 h-4 text-cyan-400" />
                <h3 className="text-sm font-bold text-slate-100">Create Zero Trust Access Policy</h3>
              </div>
              <button 
                type="button" 
                onClick={() => setIsCreatePolicyModalOpen(false)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleCreatePolicy} className="space-y-3">
              <div>
                <label className="text-[10px] text-slate-400 uppercase block mb-1">Policy Name</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. SCADA Modbus Remote Engineering Session"
                  value={newPolicyName}
                  onChange={(e) => setNewPolicyName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-200 focus:outline-none focus:ring-1 focus:ring-cyan-500"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[10px] text-slate-400 uppercase block mb-1">Target Enclave</label>
                  <select
                    value={newEnclave}
                    onChange={(e) => setNewEnclave(e.target.value as any)}
                    className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-cyan-300"
                  >
                    <option value="SCADA OT Core">SCADA OT Core</option>
                    <option value="Production DBs">Production DBs</option>
                    <option value="Cloud K8s Admin">Cloud K8s Admin</option>
                    <option value="Core Ingress Bastion">Core Ingress Bastion</option>
                    <option value="SecOps Vault">SecOps Vault</option>
                    <option value="Engineering DMZ">Engineering DMZ</option>
                  </select>
                </div>

                <div>
                  <label className="text-[10px] text-slate-400 uppercase block mb-1">Enforcement Engine</label>
                  <select
                    value={newEngine}
                    onChange={(e) => setNewEngine(e.target.value as any)}
                    className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-purple-300"
                  >
                    <option value="OpenBSD PF + WireGuard">OpenBSD PF + WireGuard</option>
                    <option value="Linux eBPF / XDP">Linux eBPF / XDP</option>
                    <option value="Palo Alto GlobalProtect">Palo Alto GlobalProtect</option>
                    <option value="FortiGate ZTNA Proxy">FortiGate ZTNA Proxy</option>
                    <option value="Hirschmann Industrial SDP">Hirschmann Industrial SDP</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="text-[10px] text-slate-400 uppercase block mb-1">Subject Role / Identity Group</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Group: Core Database Administrators"
                  value={newRoleOrGroup}
                  onChange={(e) => setNewRoleOrGroup(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-200"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[10px] text-slate-400 uppercase block mb-1">Target Host / Resource</label>
                  <input
                    type="text"
                    required
                    placeholder="e.g. db-core-cluster-01.internal"
                    value={newTargetResource}
                    onChange={(e) => setNewTargetResource(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-200"
                  />
                </div>

                <div>
                  <label className="text-[10px] text-slate-400 uppercase block mb-1">Protocols &amp; Ports</label>
                  <input
                    type="text"
                    required
                    placeholder="e.g. TCP/5432"
                    value={newPorts}
                    onChange={(e) => setNewPorts(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-200"
                  />
                </div>
              </div>

              <div className="space-y-1.5 pt-2 border-t border-slate-800">
                <span className="text-[10px] text-slate-400 uppercase font-bold block">Posture Attestation Criteria</span>
                <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                  <input
                    type="checkbox"
                    checked={newRequireTpm}
                    onChange={(e) => setNewRequireTpm(e.target.checked)}
                    className="rounded bg-slate-950 border-slate-700 text-cyan-500"
                  />
                  <span>Enforce TPM 2.0 Hardware Key Attestation</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                  <input
                    type="checkbox"
                    checked={newRequireDiskEnc}
                    onChange={(e) => setNewRequireDiskEnc(e.target.checked)}
                    className="rounded bg-slate-950 border-slate-700 text-cyan-500"
                  />
                  <span>Require LUKS / BitLocker Full Disk Encryption</span>
                </label>
              </div>

              <div className="grid grid-cols-2 gap-3 pt-1">
                <div>
                  <label className="text-[10px] text-slate-400 uppercase block mb-1">Policy Action</label>
                  <select
                    value={newAction}
                    onChange={(e) => setNewAction(e.target.value as any)}
                    className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200"
                  >
                    <option value="PERMIT_CONTINUOUS">PERMIT_CONTINUOUS</option>
                    <option value="STEP_UP_MFA">STEP_UP_MFA</option>
                    <option value="ISOLATE_QUARANTINE">ISOLATE_QUARANTINE</option>
                    <option value="AUDIT_LOG">AUDIT_LOG</option>
                  </select>
                </div>

                <div>
                  <label className="text-[10px] text-slate-400 uppercase block mb-1">Re-eval Frequency (s)</label>
                  <input
                    type="number"
                    value={newReEvalInterval}
                    onChange={(e) => setNewReEvalInterval(Number(e.target.value))}
                    className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-200"
                  />
                </div>
              </div>

              <div className="flex items-center justify-end gap-2 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsCreatePolicyModalOpen(false)}
                  className="px-3 py-1.5 rounded text-slate-400 hover:text-slate-200 bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-1.5 rounded font-bold text-slate-950 bg-cyan-400 hover:bg-cyan-300"
                >
                  Deploy ZTNA Policy
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      <ZtnaDeviceHealthDrawer
        isOpen={isDeviceHealthDrawerOpen}
        onClose={() => setIsDeviceHealthDrawerOpen(false)}
        sessions={sessions}
        edrSensors={edrSensors}
        initialSessionId={selectedHealthSessionId}
        onGrantAccess={handleGrantPeerAccess}
        onChallengeMfa={handleChallengeMfa}
        onUpgradeToPqc={handleUpgradeToPqc}
        onQuarantineDevice={handleQuarantineDevice}
      />
    </div>
  );
};
