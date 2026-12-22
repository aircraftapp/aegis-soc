export type FirewallType = 
  | 'openbsd_pf' 
  | 'freebsd_ipfw' 
  | 'linux_nftables' 
  | 'palo_alto' 
  | 'fortinet' 
  | 'cisco_firepower'
  | 'stormshield_sns'
  | 'opnsense'
  | 'checkpoint_quantum'
  | 'cilium_tetragon'
  | 'vmware_nsxt'
  | 'vmware_nsx_advanced';

export interface FirewallNode {
  id: string;
  name: string;
  type: FirewallType;
  osVersion: string;
  ip: string;
  location: string;
  status: 'enforcing' | 'monitoring' | 'degraded';
  uptime: string;
  uptimeSeconds: number;
  cpuUsage: number;
  memoryUsage: number;
  latencyMs: number;
  packetLossPct: number;
  activeRulesCount: number;
  blockedToday: number;
  throughputMbps: number;
  interfaces: {
    name: string;
    speed: string;
    rxBytes: string;
    txBytes: string;
  }[];
  activeDynamicTables: {
    tableName: string;
    entryCount: number;
    sampleEntries: string[];
  }[];
  configPreview: string;
  cliCommandSample: string;
}

export interface EdrProcessNode {
  pid: number;
  ppid: number;
  name: string;
  cmdline: string;
  user: string;
  sha256: string;
  signed: boolean;
  memoryFlags: string[];
  mitreTechnique?: string;
  status: 'running' | 'suspended' | 'terminated';
  riskLevel: 'normal' | 'suspicious' | 'malicious';
  openSockets?: string[];
  children?: EdrProcessNode[];
}

export interface EdrFimEvent {
  id: string;
  path: string;
  changeType: 'MODIFIED' | 'PERMISSION_CHANGE' | 'NEW_BINARY' | 'VERIFIED';
  baselineHash: string;
  observedHash: string;
  modifiedBy: string;
  timestamp: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  remediated?: boolean;
}

export interface EdrPreventionPolicy {
  blockMemfdExecution: boolean;
  ptraceAntiInjection: boolean;
  autoQuarantineOnHighScore: boolean;
  ransomwareCanaryShield: boolean;
  blockUnsignedBinaries: boolean;
}

export interface EdrForensicArtifact {
  id: string;
  type: 'RAM_DUMP' | 'SYSCALL_PCAP' | 'TRIAGE_BUNDLE';
  path: string;
  sizeMb: number;
  sha256: string;
  capturedAt: string;
  analystNote: string;
}

export interface EdrYaraRule {
  id: string;
  name: string;
  category: 'Memory Injection' | 'Reverse Shell' | 'Credential Access' | 'Kernel Rootkit' | 'Ransomware';
  severity: 'critical' | 'high' | 'medium';
  mitreId: string;
  description: string;
  targetPlatform: string;
  ruleDefinition: string;
}

export interface EdrSensor {
  id: string;
  hostname: string;
  os: 'OpenBSD 7.6' | 'FreeBSD 14.1' | 'Linux Ubuntu 24.04' | 'Linux RHEL 9' | 'Windows Server 2025';
  ip: string;
  kernelEngine: 'eBPF Tracepoints & LSM' | 'Capsicum & Audit(4)' | 'Linux Auditd & Landlock' | 'Sysmon & EDR MiniFilter';
  status: 'online' | 'warning' | 'quarantined';
  agentVersion: string;
  uptime: string;
  uptimeSeconds: number;
  cpuUsage: number;
  memoryUsage: number;
  latencyMs: number;
  packetLossPct: number;
  anomalyScore: number;
  activePidsCount: number;
  suspiciousEvents: {
    timestamp: string;
    process: string;
    pid: number;
    parentPid: number;
    syscall: string;
    severity: 'low' | 'medium' | 'high' | 'critical';
    details: string;
  }[];
  processTree: EdrProcessNode[];
  fimEvents: EdrFimEvent[];
  preventionPolicy: EdrPreventionPolicy;
  forensicArtifacts: EdrForensicArtifact[];
  blockedHashes?: string[];
}

export type EventSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface TelemetryEvent {
  id: string;
  timestamp: string;
  device: string;
  platform: 'OpenBSD' | 'FreeBSD' | 'Linux' | 'PaloAlto' | 'Fortinet' | 'Cisco' | 'EDR' | 'ThalesHSM';
  severity: EventSeverity;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  proto: 'TCP' | 'UDP' | 'ICMP' | 'TLS' | 'DNS' | 'SSH';
  action: 'PASS' | 'BLOCK' | 'QUARANTINE' | 'ALERT';
  message: string;
  mitreTactic?: string;
  mitreTechnique?: string;
  process?: string;
  pid?: number;
  anomalyDelta?: number;
}

export interface MitreAttackItem {
  tactic: string;
  techniqueId: string;
  techniqueName: string;
  description: string;
}

export interface BehavioralAnomaly {
  entity: string;
  baselineProfile: string;
  observedDeviation: string;
  zScore: number;
  indicator: string;
}

export interface PredictiveBehaviorModel {
  currentKillChainPhase: string;
  projectedNextPhase: string;
  likelihoodOfProgression: number;
  timeToProgressionWindow: string;
  predictedTargetAssets: string[];
  behavioralAnomalies: BehavioralAnomaly[];
  exfiltrationRisk: 'HIGH' | 'ELEVATED' | 'NOMINAL';
}

export interface IncidentAnalysisResult {
  incidentId: string;
  threatClassification: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  confidenceScore: number;
  mitreAttacks: MitreAttackItem[];
  predictiveBehaviorModel: PredictiveBehaviorModel;
  automatedRemediations: {
    openbsdPf: {
      action: string;
      commands: string[];
      pfConfSnippet: string;
    };
    freebsdIpfw: {
      action: string;
      commands: string[];
      tableRule: string;
    };
    linuxNftables: {
      action: string;
      commands: string[];
      nftRule: string;
    };
    commercialPanOs: {
      action: string;
      panOsXml: string;
      cliCommand: string;
    };
    edrResponse: {
      action: string;
      targetProcessOrHost: string;
      forensicSnapshot: string;
    };
  };
  executiveSummary: string;
  aiAgentRationale: string;
  generatedAt?: string;
}

export interface SoarPlaybookStep {
  stepNumber: number;
  phase: 'Triage & Detection' | 'Containment' | 'Eradication' | 'Recovery' | 'Post-Incident';
  name: string;
  targetPlatform: string;
  executionType: 'Automated' | 'Approval Required';
  command: string;
  expectedOutcome: string;
  rollbackAction: string;
  status?: 'pending' | 'executing' | 'completed' | 'skipped';
  logOutput?: string;
}

export type SoarScenarioType =
  | 'c2_beaconing'
  | 'syn_flood_ddos'
  | 'ransomware_lateral'
  | 'identity_pam_nhi'
  | 'cloud_k8s_microseg'
  | 'hsm_pqc_crypto'
  | 'dns_exfil_bgp'
  | 'compliance_cra_nis2';

export interface SoarPlaybook {
  playbookId: string;
  title: string;
  scenarioType: SoarScenarioType;
  objective: string;
  triggerCondition: string;
  autoExecuteOnScore: number;
  steps: SoarPlaybookStep[];
  estimatedContainmentSeconds: number;
  mitreCoverage: string[];
  lastExecutionTimestamp?: string;
  executionStatus?: 'idle' | 'running' | 'completed' | 'failed';
}

export interface AiAgentStatus {
  id: string;
  name: string;
  role: 'Log & Packet Collector' | 'Predictive Behavioral Modeler' | 'Deep Threat Hunter' | 'SOAR Autonomous Responder';
  status: 'active' | 'processing' | 'standby';
  lastAction: string;
  eventsProcessed: number;
  telemetrySource: string;
  modelConfidence: number;
}

export type UnsupervisedAlgorithm = 'Isolation Forest' | 'Gaussian Mixture Model' | 'DBSCAN Density Clustering';

export interface UnsupervisedTrainingState {
  algorithm: UnsupervisedAlgorithm;
  isTraining: boolean;
  samplesProcessed: number;
  epochsCompleted: number;
  contaminationRate: number; // e.g. 0.05 (5%)
  anomalyThresholdSigma: number; // e.g. 3.0 standard deviations
  clusteringScoreSilhouette: number; // e.g. 0.84
  baselineCentroidsCount: number;
  lastTrainedTimestamp: string;
  featureBaselines: {
    featureName: string;
    unit: string;
    mean: number;
    stdDev: number;
    upperThreshold: number;
    currentObserved: number;
  }[];
}

export interface ComplianceReportSnapshot {
  reportId: string;
  generatedAt: string;
  classification: string;
  complianceFrameworks: string[];
  incident: IncidentAnalysisResult;
  telemetrySample: TelemetryEvent[];
  fleetSummary: {
    totalFirewalls: number;
    enforcingFirewalls: number;
    totalEdrSensors: number;
    quarantinedSensors: number;
    totalDroppedToday: number;
    activeAnomaliesCount: number;
  };
  sha256Seal: string;
}

export interface RuleSimulationResult {
  id: string;
  candidateRule: string;
  targetPlatform: string;
  evaluatedFlowsCount: number;
  threatsNeutralizedCount: number;
  falsePositivesCount: number;
  safetyScore: number;
  verdict: 'SAFE_TO_DEPLOY' | 'HIGH_RISK_REGRESSION' | 'SHADOWED_RULE' | 'WARNING_SERVICE_IMPACT';
  impactedServices: {
    service: string;
    flow: string;
    impactType: 'CRITICAL_OUTAGE' | 'DEGRADED' | 'FALSE_POSITIVE';
    reason: string;
  }[];
  ruleShadowingAlert?: string;
  suggestedTuning?: string;
}

export interface FirewallAssetLifecycle {
  id: string;
  nodeName: string;
  platform: string;
  hardwareModel: string;
  currentFirmware: string;
  targetLtsFirmware: string;
  patchCompliance: 'COMPLIANT' | 'PATCH_REQUIRED' | 'CRITICAL_CVE' | 'EOL_WARNING' | 'PENDING_REVIEW';
  unpatchedCvesCount: number;
  eolDate: string;
  eosDate: string;
  daysUntilEol: number;
  lifecycleStage: 'Mainstream' | 'Extended Support' | 'Approaching EOL' | 'Legacy';
  updateCycleStatus: 'Up to Date' | 'Staging Validation' | 'Sandbox Canary' | 'Pilot Rollout' | 'Production Deployment' | 'Quarantined (VLAN 999)';
  deploymentProgressPct: number;
  lastPatchAudit: string;
}

export interface DiscoveredAsset {
  id: string;
  ip: string;
  mac: string;
  hostname: string;
  vendor: string;
  deviceType: 'Industrial Gateway' | 'Unmanaged Host' | 'IoT Device' | 'Network Switch' | 'Rogue Bastion';
  snmpSysDescr: string;
  discoveryMethod: 'ARP Probe' | 'SNMP v2c/v3 Sweep' | 'LLDP Multicast';
  discoveredAt: string;
  status: 'Pending Review' | 'Enrolled' | 'Quarantined';
  subnet: string;
  openPorts: number[];
}

export interface AdaptiveFirewallRule {
  id: string;
  name: string;
  conditionMetric: 'anomalyScore' | 'suspiciousEventsCount' | 'cpuUsage' | 'quarantineStatus';
  conditionOperator: '>' | '>=' | '<' | '==';
  thresholdValue: number | string;
  targetSensorHostname: string; // 'ALL_HOSTS' or specific hostname
  associatedFirewallId: string; // 'ALL_FLEET' or specific fwId
  firewallZone: 'DMZ' | 'Internal LAN' | 'OT SCADA Purdue Level 2' | 'Cloud VPC' | 'Core Ingress';
  restrictiveAction: 'BLOCK_IP_TABLE' | 'RATE_LIMIT_ZONE' | 'PORT_ISOLATION' | 'ENFORCE_PQC_ENCLAVE';
  generatedRuleSnippet: string;
  isEnabled: boolean;
  isTriggered: boolean;
  lastEvaluatedTime: string;
  breachingHostDetails?: {
    hostname: string;
    ip: string;
    observedValue: number | string;
  };
}

export interface ThreatIntelIoc {
  id: string;
  indicatorValue: string;
  type: 'IPv4' | 'Domain' | 'SHA-256' | 'CIDR' | 'CVE';
  feedSource: 'CISA KEV' | 'AlienVault OTX' | 'AbuseIPDB' | 'abuse.ch Feodo' | 'MISP CIRCL';
  threatActor: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  confidenceScore: number; // 0 - 100
  targetSector: string;
  mitreTactic: string;
  cveReferences: string[];
  description: string;
  firstSeen: string;
  lastUpdated: string;
  geolocation?: {
    lat: number;
    lng: number;
    city: string;
    country: string;
    countryCode: string;
    asn: string;
    elevationMeters: number;
  };
}

export interface IotDeviceFingerprint {
  id: string;
  ip: string;
  mac: string;
  ouiPrefix: string;
  ouiVendor: string;
  ouiCountry: string;
  hardwareModelCandidate: string;
  hardwareCategory: 'Programmable Logic Controller (PLC)' | 'Remote Terminal Unit (RTU)' | 'Industrial Managed Switch' | 'Safety Instrumented System (SIS)' | 'Human Machine Interface (HMI)' | 'Rogue Embedded Bastion / Shadow IoT';
  purdueLevel: 'Level 1 Sensing & Manipulation' | 'Level 2 Supervisory Control' | 'Level 3 Operations DMZ';
  packetEntropy: {
    shannonEntropyScore: number; // 0.0 - 8.0 bits
    entropyClassification: 'Deterministic RTOS (Static Window)' | 'Standard General Purpose OS' | 'High Entropy / Encrypted Beaconing';
    tcpInitialWindowSize: number;
    ipIdRandomness: 'Sequential / Zero' | 'Incremental by Host' | 'Cryptographically Random (ASLR)';
    defaultTtl: number;
    tcpOptionsSignature: string;
    payloadEntropyBits: number;
  };
  detectedIndustrialProtocols: string[];
  firmwareGuess: string;
  riskRating: 'critical' | 'high' | 'medium' | 'low';
  quarantineRecommended: boolean;
  fingerprintConfidence: number; // 0 - 100%
  lastAnalyzedAt: string;
}

