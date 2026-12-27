import { useState, useEffect, useRef, useCallback, Suspense } from 'react';
import { FileDown, Loader2 } from 'lucide-react';
import { TopNav, AppNavTab } from './components/TopNav';
import { DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG, INITIAL_HIGH_RISK_EE_SEA_ASNS } from './data/asnGeofencingCatalog';
import { WorkspaceBreadcrumb } from './components/WorkspaceBreadcrumb';
import { LiveTelemetryStreamDrawer } from './components/LiveTelemetryStreamDrawer';
import { SocOverview } from './components/SocOverview';
import { MultiTenantTopologyGraph } from './components/MultiTenantTopologyGraph';
import { GlobalThreatGeoHeatmap } from './components/GlobalThreatGeoHeatmap';
import { TelemetrySurfaceMatrix } from './components/TelemetrySurfaceMatrix';
import { ThreatIntelFeed } from './components/ThreatIntelFeed';
import { TrademarkPatentFooterBar } from './components/TrademarkPatentNotice';
import { lazyWithRetry } from './utils/lazyWithRetry';
import type { RpkiRouteMapRejectionRequest } from './components/RpkiHijackAlertCenter';
import type { InfoconLevel } from './components/MilitaryDefenseCommandView';
import {
  buildIsolationPlaybookSteps,
  QuarantineAssetRequest,
} from './utils/firmwareIntegrity';

// Resilient route-level code splitting with automatic retry on transient module fetch errors
const LandingPage = lazyWithRetry(() => import('./components/LandingPage').then((m) => ({ default: m.LandingPage })));
const SystemHealthDashboard = lazyWithRetry(() => import('./components/SystemHealthDashboard').then((m) => ({ default: m.SystemHealthDashboard })));
const FirewallFleetView = lazyWithRetry(() => import('./components/FirewallFleetView').then((m) => ({ default: m.FirewallFleetView })));
const MultiOsKernelLabView = lazyWithRetry(() => import('./components/MultiOsKernelLabView').then((m) => ({ default: m.MultiOsKernelLabView })));
const EdrXdrTelemetryView = lazyWithRetry(() => import('./components/EdrXdrTelemetryView').then((m) => ({ default: m.EdrXdrTelemetryView })));
const PredictiveBehavioralView = lazyWithRetry(() => import('./components/PredictiveBehavioralView').then((m) => ({ default: m.PredictiveBehavioralView })));
const UnsupervisedModelTrainer = lazyWithRetry(() => import('./components/UnsupervisedModelTrainer').then((m) => ({ default: m.UnsupervisedModelTrainer })));
const AiAgentSoarCenter = lazyWithRetry(() => import('./components/AiAgentSoarCenter').then((m) => ({ default: m.AiAgentSoarCenter })));
const RuleConverterModal = lazyWithRetry(() => import('./components/RuleConverterModal').then((m) => ({ default: m.RuleConverterModal })));
const ExportComplianceReportModal = lazyWithRetry(() => import('./components/ExportComplianceReportModal').then((m) => ({ default: m.ExportComplianceReportModal })));
const ComplianceArtifactsDrawer = lazyWithRetry(() => import('./components/ComplianceArtifactsDrawer').then((m) => ({ default: m.ComplianceArtifactsDrawer })));
const VirtualSandboxModule = lazyWithRetry(() => import('./components/VirtualSandboxModule').then((m) => ({ default: m.VirtualSandboxModule })));
const RedTeamOperationsCenter = lazyWithRetry(() => import('./components/RedTeamOperationsCenter').then((m) => ({ default: m.RedTeamOperationsCenter })));
const AssetLifecycleDashboard = lazyWithRetry(() => import('./components/AssetLifecycleDashboard').then((m) => ({ default: m.AssetLifecycleDashboard })));
const PhysicalHardwareAuditView = lazyWithRetry(() => import('./components/PhysicalHardwareAuditView').then((m) => ({ default: m.PhysicalHardwareAuditView })));
const NetworkDiscoveryTool = lazyWithRetry(() => import('./components/NetworkDiscoveryTool').then((m) => ({ default: m.NetworkDiscoveryTool })));
const VxlanGeneveMultiTenancyGuide = lazyWithRetry(() => import('./components/VxlanGeneveMultiTenancyGuide').then((m) => ({ default: m.VxlanGeneveMultiTenancyGuide })));
const DarkFiberResiliencyTopology = lazyWithRetry(() => import('./components/DarkFiberResiliencyTopology').then((m) => ({ default: m.DarkFiberResiliencyTopology })));
const GlobalFiberConnectivityAudit = lazyWithRetry(() => import('./components/GlobalFiberConnectivityAudit').then((m) => ({ default: m.GlobalFiberConnectivityAudit })));
const BgpEcmpIsisPeeringPanel = lazyWithRetry(() => import('./components/BgpEcmpIsisPeeringPanel').then((m) => ({ default: m.BgpEcmpIsisPeeringPanel })));
const ThreatDensityHeatmap = lazyWithRetry(() => import('./components/ThreatDensityHeatmap').then((m) => ({ default: m.ThreatDensityHeatmap })));
const GlobalCtiIntelligenceMap = lazyWithRetry(() => import('./components/GlobalCtiIntelligenceMap').then((m) => ({ default: m.GlobalCtiIntelligenceMap })));
const SecuritySolutionsFlowMatrix = lazyWithRetry(() => import('./components/SecuritySolutionsFlowMatrix').then((m) => ({ default: m.SecuritySolutionsFlowMatrix })));
const OtItPqcFileGateway = lazyWithRetry(() => import('./components/OtItPqcFileGateway').then((m) => ({ default: m.OtItPqcFileGateway })));
const ZtnaManagementConsole = lazyWithRetry(() => import('./components/ZtnaManagementConsole').then((m) => ({ default: m.ZtnaManagementConsole })));
const ZeroTrustAgentsHub = lazyWithRetry(() => import('./components/ZeroTrustAgentsHub').then((m) => ({ default: m.ZeroTrustAgentsHub })));
const EnterprisePamMicrosegHubView = lazyWithRetry(() => import('./components/EnterprisePamMicrosegHubView').then((m) => ({ default: m.EnterprisePamMicrosegHubView })));
const RbacAbacGovernanceView = lazyWithRetry(() => import('./components/RbacAbacGovernanceView').then((m) => ({ default: m.RbacAbacGovernanceView })));
const DarkWebThreatIntel = lazyWithRetry(() => import('./components/DarkWebThreatIntel').then((m) => ({ default: m.DarkWebThreatIntel })));
const ProactiveZeroDayIntelligence = lazyWithRetry(() => import('./components/ProactiveZeroDayIntelligence').then((m) => ({ default: m.ProactiveZeroDayIntelligence })));
const EuNasscomGrcGovernanceHub = lazyWithRetry(() => import('./components/EuNasscomGrcGovernanceHub').then((m) => ({ default: m.EuNasscomGrcGovernanceHub })));
const DoraComplianceDashboard = lazyWithRetry(() => import('./components/DoraComplianceDashboard').then((m) => ({ default: m.DoraComplianceDashboard })));
const Nis2RecyfGovernanceHub = lazyWithRetry(() => import('./components/Nis2RecyfGovernanceHub').then((m) => ({ default: m.Nis2RecyfGovernanceHub })));
const SecurityPolicyOperationsHub = lazyWithRetry(() => import('./components/SecurityPolicyOperationsHub').then((m) => ({ default: m.SecurityPolicyOperationsHub })));
const CyberInsuranceAssuranceHub = lazyWithRetry(() => import('./components/CyberInsuranceAssuranceHub').then((m) => ({ default: m.CyberInsuranceAssuranceHub })));
const AnssiBackupRestorePanel = lazyWithRetry(() => import('./components/AnssiBackupRestorePanel').then((m) => ({ default: m.AnssiBackupRestorePanel })));
const FullCircleEpcHub = lazyWithRetry(() => import('./components/FullCircleEpcHub').then((m) => ({ default: m.FullCircleEpcHub })));
const RoutingProtocolsEcmpHub = lazyWithRetry(() => import('./components/RoutingProtocolsEcmpHub').then((m) => ({ default: m.RoutingProtocolsEcmpHub })));
const ExecutivePresentationDeck = lazyWithRetry(() => import('./components/ExecutivePresentationDeck').then((m) => ({ default: m.ExecutivePresentationDeck })));
const SiemIntegrationHub = lazyWithRetry(() => import('./components/SiemIntegrationHub').then((m) => ({ default: m.SiemIntegrationHub })));
const TelecomCarrierSecurityHub = lazyWithRetry(() => import('./components/TelecomCarrierSecurityHub').then((m) => ({ default: m.TelecomCarrierSecurityHub })));
const LegalEvidenceVault = lazyWithRetry(() => import('./components/LegalEvidenceVault').then((m) => ({ default: m.LegalEvidenceVault })));
const UsptoIpOfficeCommandView = lazyWithRetry(() => import('./components/UsptoIpOfficeCommandView').then((m) => ({ default: m.UsptoIpOfficeCommandView })));
const ForensicChainOfCustodyDashboard = lazyWithRetry(() => import('./components/ForensicChainOfCustodyDashboard').then((m) => ({ default: m.ForensicChainOfCustodyDashboard })));
const PqcReadinessScorecard = lazyWithRetry(() => import('./components/PqcReadinessScorecard').then((m) => ({ default: m.PqcReadinessScorecard })));
const OpenSourceVpnPqcConsole = lazyWithRetry(() => import('./components/OpenSourceVpnPqcConsole').then((m) => ({ default: m.OpenSourceVpnPqcConsole })));
const PqcTunnelMonitorTab = lazyWithRetry(() => import('./components/PqcTunnelMonitorTab').then((m) => ({ default: m.PqcTunnelMonitorTab })));
const SixSigmaQualityControlDashboard = lazyWithRetry(() => import('./components/SixSigmaQualityControlDashboard').then((m) => ({ default: m.SixSigmaQualityControlDashboard })));
const CriticalSectorCrisisHub = lazyWithRetry(() => import('./components/CriticalSectorCrisisHub').then((m) => ({ default: m.CriticalSectorCrisisHub })));
const GlobalInfrastructureStatus = lazyWithRetry(() => import('./components/GlobalInfrastructureStatus').then((m) => ({ default: m.GlobalInfrastructureStatus })));
const GreenDataCenterDashboard = lazyWithRetry(() => import('./components/GreenDataCenterDashboard').then((m) => ({ default: m.GreenDataCenterDashboard })));
const KnowledgeHubView = lazyWithRetry(() => import('./components/KnowledgeHubView').then((m) => ({ default: m.KnowledgeHubView })));
const PermissiveOssSbomCatalogView = lazyWithRetry(() => import('./components/PermissiveOssSbomCatalogView').then((m) => ({ default: m.PermissiveOssSbomCatalogView })));
const HardwareInventoryLifecycleTracker = lazyWithRetry(() => import('./components/HardwareInventoryLifecycleTracker').then((m) => ({ default: m.HardwareInventoryLifecycleTracker })));
const EnterpriseBillingAndInvestors = lazyWithRetry(() => import('./components/EnterpriseBillingAndInvestors').then((m) => ({ default: m.EnterpriseBillingAndInvestors })));
const SystemArchitectureView = lazyWithRetry(() => import('./components/SystemArchitectureView').then((m) => ({ default: m.SystemArchitectureView })));
const TopologyRpkiBgpOverlayD3 = lazyWithRetry(() => import('./components/TopologyRpkiBgpOverlayD3').then((m) => ({ default: m.TopologyRpkiBgpOverlayD3 })));
const MilitaryDefenseCommandView = lazyWithRetry(() => import('./components/MilitaryDefenseCommandView').then((m) => ({ default: m.MilitaryDefenseCommandView })));
import { I18nProvider, useI18n, LanguageCode } from './i18n/translations';
import { FirebaseProvider, useFirebase } from './context/FirebaseContext';
import { AccessControlProvider } from './context/AccessControlContext';
import { ThemeProvider } from './context/ThemeContext';
import { FirestoreErrorBoundary } from './components/FirestoreErrorBoundary';
import { 
  INITIAL_FIREWALL_NODES, 
  INITIAL_EDR_SENSORS, 
  INITIAL_TELEMETRY_STREAM, 
  INITIAL_AI_AGENTS,
  THREE_AUTOMATED_PLAYBOOKS,
  INITIAL_UNSUPERVISED_TRAINING,
  ATTACK_SCENARIOS 
} from './data/mockSecurityData';
import { INITIAL_FIREWALL_LIFECYCLES } from './data/lifecycleAndSandboxData';
import {
  ComplianceAuditActionType,
  ComplianceAuditActorType,
  ComplianceAuditLogEntry,
  GlobalDenyListEntry,
  INITIAL_COMPLIANCE_AUDIT_LOG_30D,
  INITIAL_GLOBAL_DENY_LIST,
} from './data/complianceAuditLogData';
import { autonomousAuditorService } from './services/autonomousAuditorService';
import type { SocVolumetricAlertPayload } from './components/FirewallRuleHitTrendD3';
import { CentralBankOpsCommandView } from './components/CentralBankOpsCommandView';
import { 
  FirewallNode, 
  EdrSensor, 
  EdrProcessNode,
  EdrPreventionPolicy,
  TelemetryEvent, 
  AiAgentStatus, 
  IncidentAnalysisResult, 
  SoarPlaybook,
  UnsupervisedTrainingState,
  UnsupervisedAlgorithm,
  FirewallAssetLifecycle
} from './types/security';

const VALID_TABS: AppNavTab[] = [
  'overview',
  'banking_ops',
  'military_defense',
  'cti_maps',
  'infra_status',
  'threat_intel',
  'siem_hub',
  'telecom_carrier',
  'dark_web_intel',
  'zero_day_intel',
  'topology',
  'routing_protocols',
  'architecture',
  'full_circle_epc',
  'telemetry_matrix',
  'file_gateway',
  'pqc_readiness',
  'vpn_pqc',
  'pqc_tunnel_monitor',
  'ztna',
  'zero_trust_agents',
  'pam_microseg_hub',
  'rbac_abac',
  'discovery',
  'grc_eu_nasscom',
  'dora_compliance',
  'nis2_recyf',
  'security_policy_ops',
  'cyber_insurance',
  'anssi_backup',
  'legal_vault',
  'uspto_ip_office',
  'chain_of_custody',
  'six_sigma_qc',
  'crisis_sectors',
  'health',
  'green_dc',
  'firewalls',
  'multi_os_lab',
  'sandbox',
  'lifecycle',
  'hardware_audit',
  'edr',
  'predictive',
  'training',
  'soar',
  'red_team',
  'knowledge',
  'oss_sbom',
  'billing',
];

function updateProcessTreeRecursive(
  nodes: EdrProcessNode[],
  predicate: (node: EdrProcessNode) => boolean,
  updater: (node: EdrProcessNode) => EdrProcessNode,
  cascadeToChildren = false
): EdrProcessNode[] {
  return nodes.map((node) => {
    const matched = predicate(node);
    const updatedNode = matched ? updater(node) : node;
    if (updatedNode.children && updatedNode.children.length > 0) {
      return {
        ...updatedNode,
        children: updateProcessTreeRecursive(
          updatedNode.children,
          matched && cascadeToChildren ? () => true : predicate,
          updater,
          cascadeToChildren
        ),
      };
    }
    return updatedNode;
  });
}

function getInitialRoute(): { viewMode: 'landing' | 'app'; tab: AppNavTab } {
  if (typeof window !== 'undefined') {
    const hash = window.location.hash;
    if (hash.startsWith('#/app')) {
      const maybeTab = hash.replace('#/app/', '').replace('#/app', '') as AppNavTab;
      return {
        viewMode: 'app',
        tab: VALID_TABS.includes(maybeTab) ? maybeTab : 'overview',
      };
    }
  }
  return { viewMode: 'landing', tab: 'overview' };
}

function AppContent() {
  const initialRoute = getInitialRoute();
  const [viewMode, setViewMode] = useState<'landing' | 'app'>(initialRoute.viewMode);
  const [activeTab, setActiveTab] = useState<AppNavTab>(initialRoute.tab);
  const [previousTab, setPreviousTab] = useState<AppNavTab | null>(null);
  const [isPresentationOpen, setIsPresentationOpen] = useState<boolean>(
    () => typeof window !== 'undefined' && window.location.hash.startsWith('#/presentation')
  );
  const [presentationSlideIdx, setPresentationSlideIdx] = useState<number>(0);
  const [firewalls, setFirewalls] = useState<FirewallNode[]>(INITIAL_FIREWALL_NODES);
  const [edrSensors, setEdrSensors] = useState<EdrSensor[]>(INITIAL_EDR_SENSORS);
  const [telemetryEvents, setTelemetryEvents] = useState<TelemetryEvent[]>(INITIAL_TELEMETRY_STREAM);
  const [seedHuntEvent, setSeedHuntEvent] = useState<TelemetryEvent | null>(null);
  const [aiAgents, setAiAgents] = useState<AiAgentStatus[]>(INITIAL_AI_AGENTS);
  const [playbooks, setPlaybooks] = useState<SoarPlaybook[]>(THREE_AUTOMATED_PLAYBOOKS);
  const [activePlaybookId, setActivePlaybookId] = useState<string>('PB-SOAR-01');
  const [isAutonomousMode, setIsAutonomousMode] = useState<boolean>(true);
  const [infoconLevel, setInfoconLevel] = useState<InfoconLevel>(3);
  const { user, socConfig, saveSocConfig } = useFirebase();
  const { lang, setLang } = useI18n();

  // Hydrate persisted operator SOC settings when signed in
  useEffect(() => {
    if (socConfig) {
      setIsAutonomousMode(socConfig.autonomousSoarMode);
      if (
        socConfig.preferredLanguage &&
        (['en', 'fr', 'de', 'es', 'ja'] as LanguageCode[]).includes(socConfig.preferredLanguage)
      ) {
        setLang(socConfig.preferredLanguage);
      }
    }
  }, [socConfig, setLang]);

  const handleToggleAutonomousMode = () => {
    setIsAutonomousMode((prev) => {
      const next = !prev;
      if (user) {
        void saveSocConfig({
          preferredLanguage: socConfig?.preferredLanguage || lang,
          carbonAwareEnabled: socConfig?.carbonAwareEnabled ?? true,
          defaultCarbonTargetPct: socConfig?.defaultCarbonTargetPct ?? 35,
          autonomousSoarMode: next,
        });
      }
      return next;
    });
  };

  const handleChangeInfoconLevel = (level: InfoconLevel) => {
    setInfoconLevel(level);
    if (level <= 2 && !isAutonomousMode) {
      setIsAutonomousMode(true);
    }
  };
  const [unsupervisedState, setUnsupervisedState] = useState<UnsupervisedTrainingState>(INITIAL_UNSUPERVISED_TRAINING);
  const [lifecycleAssets, setLifecycleAssets] = useState<FirewallAssetLifecycle[]>(INITIAL_FIREWALL_LIFECYCLES);

  const [selectedFwId, setSelectedFwId] = useState<string>('fw-openbsd-01');
  const [selectedSensorId, setSelectedSensorId] = useState<string>('edr-lin-k8s01');
  const [topologySubView, setTopologySubView] = useState<'threat_heatmap' | 'microsegmentation' | 'vxlan_geneve' | 'dark_fiber_resiliency' | 'global_fiber_audit' | 'bgp_ecmp_isis'>('threat_heatmap');
  const [ctiMapSubView, setCtiMapSubView] = useState<'cti_intelligence' | 'geo_heatmap'>('cti_intelligence');
  const [matrixSubView, setMatrixSubView] = useState<'flow_matrix' | 'telemetry_surface'>('flow_matrix');
  
  // Real-time streaming controls
  const [isStreaming, setIsStreaming] = useState<boolean>(true);
  const [streamSpeed, setStreamSpeed] = useState<number>(1);
  const [isRuleConverterOpen, setIsRuleConverterOpen] = useState<boolean>(false);
  const [isExportReportOpen, setIsExportReportOpen] = useState<boolean>(false);
  const [isComplianceArtifactsOpen, setIsComplianceArtifactsOpen] = useState<boolean>(false);
  const [isAnalyzing, setIsAnalyzing] = useState<boolean>(false);
  const [isSoarExecuting, setIsSoarExecuting] = useState<boolean>(false);
  const [isPinging, setIsPinging] = useState<boolean>(false);
  const [isDeploying, setIsDeploying] = useState<boolean>(false);
  const [rpkiRouteMapRejections, setRpkiRouteMapRejections] = useState<RpkiRouteMapRejectionRequest[]>([]);
  const topologyCanvasRef = useRef<HTMLDivElement | null>(null);
  const [isExportingTopologyPdf, setIsExportingTopologyPdf] = useState<boolean>(false);
  const [topologyPdfNotice, setTopologyPdfNotice] = useState<string | null>(null);

  const getPrimaryTopologySvg = useCallback((): SVGSVGElement | null => {
    const root = topologyCanvasRef.current;
    if (!root) return null;
    const svgs = Array.from(root.querySelectorAll('svg'));
    let best: SVGSVGElement | null = null;
    let bestArea = 0;
    for (const svg of svgs) {
      const rect = svg.getBoundingClientRect();
      if (rect.width >= 280 && rect.height >= 140) {
        const area = rect.width * rect.height;
        if (area > bestArea) {
          bestArea = area;
          best = svg;
        }
      }
    }
    return best;
  }, []);

  const activeTopologyTitle =
    topologySubView === 'threat_heatmap'
      ? 'Global Network Topology & Real-Time Threat Density Heatmap'
      : topologySubView === 'microsegmentation'
      ? '4-Domain Microsegmentation Topology: IT, Datacenters, DMZ & OT/ICS'
      : topologySubView === 'dark_fiber_resiliency'
      ? 'Dark Fiber Resiliency Topology — DWDM, VXLAN & EVPN-BGP (D3.js)'
      : topologySubView === 'global_fiber_audit'
      ? 'Global Fiber Connectivity Audit — Subsea & Terrestrial Routes'
      : topologySubView === 'bgp_ecmp_isis'
      ? 'BGP (eBGP / EVPN), ECMP Multipath & IS-IS Underlay Peering'
      : 'VXLAN & GENEVE Multi-Tenancy Overlay Reference Topologies';

  const handleExportCombinedTopologyVectorPdf = async () => {
    setIsExportingTopologyPdf(true);
    setTopologyPdfNotice(null);
    try {
      const rpkiSvg = document.querySelector<SVGSVGElement>('svg[data-rpki-export-svg="true"]');
      const topologySvg = getPrimaryTopologySvg();
      const { exportTopologyAndRpkiVectorPdf } = await import('./utils/exportTopologyVectorPdf');
      const result = await exportTopologyAndRpkiVectorPdf({
        briefingTitle: 'AegisCore Executive Network Topology & RPKI Briefing',
        activeTopologyLabel: activeTopologyTitle,
        topologySvgElement: topologySvg,
        rpkiSvgElement: rpkiSvg,
        activeFiltersSummary: `Active View: ${topologySubView} · Multi-OS Firewalls: ${firewalls.length} · RPKI Rejections: ${rpkiRouteMapRejections.length}`,
        firewallFleetCount: firewalls.length,
        autoBlockConfig: DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG,
        blockedAsns: INITIAL_HIGH_RISK_EE_SEA_ASNS.filter((a) => a.enabled),
        theme: 'executive_dark',
      });
      setTopologyPdfNotice(
        `Executive Vector PDF ready: ${result.filename} (${result.pageCount} lossless vector pages · SHA-256 ${result.digest})`
      );
    } catch {
      setTopologyPdfNotice('Unable to generate Executive Vector PDF. Ensure a topology map is rendered.');
    } finally {
      setIsExportingTopologyPdf(false);
    }
  };
  const [globalDenyList, setGlobalDenyList] = useState<GlobalDenyListEntry[]>(
    INITIAL_GLOBAL_DENY_LIST
  );
  const [complianceAuditLog, setComplianceAuditLog] = useState<ComplianceAuditLogEntry[]>(
    INITIAL_COMPLIANCE_AUDIT_LOG_30D
  );

  const appendComplianceAuditEntry = (entry: {
    actionType: ComplianceAuditActionType;
    actorType: ComplianceAuditActorType;
    actorId: string;
    actorName: string;
    targetAsset: string;
    summary: string;
    complianceRef: string;
    outcome?: 'ENFORCED' | 'REVERTED' | 'VERIFIED';
  }) => {
    const record: ComplianceAuditLogEntry = {
      id: `AUD-${new Date().getUTCFullYear()}-${String(Math.floor(1000 + Math.random() * 9000))}`,
      timestampUtc: new Date().toISOString(),
      actionType: entry.actionType,
      actorType: entry.actorType,
      actorId: entry.actorId,
      actorName: entry.actorName,
      targetAsset: entry.targetAsset,
      summary: entry.summary,
      complianceRef: entry.complianceRef,
      outcome: entry.outcome ?? 'ENFORCED',
    };
    setComplianceAuditLog((prev) => [record, ...prev]);
  };

  const activeSocActor = {
    actorType: 'SOC_ENGINEER' as const,
    actorId: user?.email
      ? `SOC-ENG-${user.email.split('@')[0].toUpperCase().slice(0, 12)}`
      : 'SOC-ENG-M.CHEN',
    actorName: user?.displayName || 'Marcus Chen (Tier-3 SOC Lead)',
  };

  const handleDispatchSocVolumetricAlert = (payload: SocVolumetricAlertPayload) => {
    const now = new Date();
    const ts =
      now.toTimeString().split(' ')[0] +
      '.' +
      String(now.getMilliseconds()).padStart(3, '0');
    setTelemetryEvents((prev) => [
      {
        id: `evt-soc-vol-${Date.now()}`,
        timestamp: ts,
        device: payload.nodeName,
        platform: 'Linux',
        severity: 'critical',
        srcIp: payload.sourceIp,
        srcPort: 443,
        dstIp: '10.42.0.1',
        dstPort: 443,
        proto: 'TCP',
        action: 'ALERT',
        message: `[${payload.alertId}] SOC Auto-Alert: ${payload.observedHitsPerHour.toLocaleString()} hits/h exceeded ${payload.sigmaTolerance.toFixed(1)}σ 24h threshold (${payload.thresholdHitsPerHour.toLocaleString()}/h) on rule ${payload.ruleCode} · Notified ${payload.channel}`,
        mitreTactic: 'Impact',
        mitreTechnique: 'T1498 - Network Denial of Service',
        anomalyDelta: payload.zScore,
      },
      ...prev.slice(0, 150),
    ]);
    appendComplianceAuditEntry({
      actionType: 'PLAYBOOK_EXECUTION',
      actorType: payload.mode === 'AUTO_ARMED' ? 'AI_AGENT' : activeSocActor.actorType,
      actorId: payload.mode === 'AUTO_ARMED' ? 'AEGIS-VOLUMETRIC-WATCHER' : activeSocActor.actorId,
      actorName:
        payload.mode === 'AUTO_ARMED'
          ? 'AegisCore Volumetric Alert Engine'
          : activeSocActor.actorName,
      targetAsset: `${payload.nodeName} (${payload.ruleCode})`,
      summary: `Dispatched ${payload.alertId} to ${payload.channel}: ${payload.observedHitsPerHour.toLocaleString()} hits/h exceeded ${payload.sigmaTolerance.toFixed(1)}σ threshold (${payload.thresholdHitsPerHour.toLocaleString()}/h, +${payload.zScore}σ, src ${payload.sourceIp}).`,
      complianceRef: 'NIST SP 800-61 · ISO 27001 A.16.1',
      outcome: 'ENFORCED',
    });
  };

  const handleAddToGlobalDenyList = (entry: {
    indicator: string;
    type: 'IPv4' | 'SHA256';
    severity: 'critical' | 'high' | 'medium';
    reason: string;
  }) => {
    const normalized = entry.indicator.trim();
    if (!normalized) return;
    const fwToken =
      entry.type === 'SHA256' ? `sha256:${normalized.slice(0, 16)}` : normalized;

    setFirewalls((prev) =>
      prev.map((fw) => {
        if (fw.activeDynamicTables.length === 0) return fw;
        const updatedTables = fw.activeDynamicTables.map((t, idx) => {
          if (idx === 0 && !t.sampleEntries.includes(fwToken)) {
            return {
              ...t,
              entryCount: t.entryCount + 1,
              sampleEntries: [fwToken, ...t.sampleEntries],
            };
          }
          return t;
        });
        return { ...fw, activeDynamicTables: updatedTables };
      })
    );

    const fwCount = firewalls.length;
    setGlobalDenyList((prev) => {
      if (prev.some((d) => d.indicator.toLowerCase() === normalized.toLowerCase())) {
        return prev;
      }
      return [
        {
          id: `gdl-${Date.now()}`,
          indicator: normalized,
          type: entry.type,
          severity: entry.severity,
          addedBy: activeSocActor.actorId,
          addedAtUtc: new Date().toISOString(),
          reason: entry.reason,
          syncedFirewallsCount: fwCount,
        },
        ...prev,
      ];
    });

    appendComplianceAuditEntry({
      actionType: 'FIREWALL_RULE_CHANGE',
      ...activeSocActor,
      targetAsset: `All ${fwCount} Perimeter Firewalls`,
      summary: `Added ${entry.type} indicator ${entry.type === 'SHA256' ? `${normalized.slice(0, 20)}...` : normalized} to Global Deny List and synced dynamic block tables fleet-wide (${entry.reason}).`,
      complianceRef: 'NIS2 Art. 21 · ARTEX-DC-01',
      outcome: 'ENFORCED',
    });
  };

  const handleRemoveFromGlobalDenyList = (indicator: string) => {
    const normalized = indicator.trim();
    const shaToken = `sha256:${normalized.slice(0, 16)}`;

    setGlobalDenyList((prev) =>
      prev.filter((d) => d.indicator.toLowerCase() !== normalized.toLowerCase())
    );

    setFirewalls((prev) =>
      prev.map((fw) => ({
        ...fw,
        activeDynamicTables: fw.activeDynamicTables.map((t) => {
          const filtered = t.sampleEntries.filter(
            (e) => e !== normalized && e !== shaToken
          );
          const removedDelta = t.sampleEntries.length - filtered.length;
          return removedDelta > 0
            ? {
                ...t,
                entryCount: Math.max(0, t.entryCount - removedDelta),
                sampleEntries: filtered,
              }
            : t;
        }),
      }))
    );

    appendComplianceAuditEntry({
      actionType: 'FIREWALL_RULE_CHANGE',
      ...activeSocActor,
      targetAsset: `All ${firewalls.length} Perimeter Firewalls`,
      summary: `Removed indicator ${normalized.length > 24 ? `${normalized.slice(0, 20)}...` : normalized} from Global Deny List and purged synchronized perimeter firewall tables.`,
      complianceRef: 'SecNumCloud 3.2 · Change Control',
      outcome: 'REVERTED',
    });
  };

  const handleSyncAllPerimeterFirewalls = () => {
    const tokens = globalDenyList.map((d) =>
      d.type === 'SHA256' ? `sha256:${d.indicator.slice(0, 16)}` : d.indicator
    );

    setFirewalls((prev) =>
      prev.map((fw) => {
        if (fw.activeDynamicTables.length === 0) return fw;
        const updatedTables = fw.activeDynamicTables.map((t, idx) => {
          if (idx !== 0) return t;
          const missing = tokens.filter((tok) => !t.sampleEntries.includes(tok));
          if (missing.length === 0) return t;
          return {
            ...t,
            entryCount: t.entryCount + missing.length,
            sampleEntries: [...missing, ...t.sampleEntries],
          };
        });
        return { ...fw, activeDynamicTables: updatedTables };
      })
    );

    setGlobalDenyList((prev) =>
      prev.map((item) => ({
        ...item,
        syncedFirewallsCount: firewalls.length,
      }))
    );

    appendComplianceAuditEntry({
      actionType: 'FIREWALL_RULE_CHANGE',
      ...activeSocActor,
      targetAsset: `All ${firewalls.length} Perimeter Firewalls`,
      summary: `Verified & force-synced ${globalDenyList.length} Global Deny List indicators across OpenBSD PF, FreeBSD IPFW, Linux eBPF/nftables & PAN-OS perimeter nodes.`,
      complianceRef: 'DORA Art. 9 · ARTEX-DC-01',
      outcome: 'VERIFIED',
    });
  };

  // Keep background Autonomous Auditor synchronized with live fleet telemetry across all tabs
  useEffect(() => {
    const onlineFirewalls = firewalls.filter((f) => f.status !== 'degraded').length;
    const onlineSensors = edrSensors.filter((s) => s.status !== 'quarantined').length;
    const totalAssets = firewalls.length + edrSensors.length;
    const activeAssets = onlineFirewalls + onlineSensors;
    const compositeUptimePct =
      totalAssets > 0 ? Number((99.85 + (activeAssets / totalAssets) * 0.14).toFixed(2)) : 99.98;
    const criticalEvents = telemetryEvents.filter((e) => e.severity === 'critical').length;
    const avgPlaybookContainmentSec =
      playbooks.length > 0
        ? Math.round(
            playbooks.reduce((acc, p) => acc + (p.estimatedContainmentSeconds || 45), 0) /
              playbooks.length
          )
        : 42;
    autonomousAuditorService.updateComplianceState({
      compositeUptimePct,
      onlineFirewalls,
      totalFirewalls: firewalls.length,
      onlineSensors,
      totalSensors: edrSensors.length,
      mttdSec: Math.max(14, 34 + Math.min(12, criticalEvents * 2)),
      mttcSec: Math.max(28, avgPlaybookContainmentSec + 18),
    });
  }, [firewalls, edrSensors, telemetryEvents, playbooks]);

  // Latest Incident & Behavioral Analysis
  const [latestAnalysis, setLatestAnalysis] = useState<IncidentAnalysisResult | null>({
    incidentId: 'INC-2026-8910',
    threatClassification: 'Multi-Vector C2 Beaconing & Lateral Memory Injection',
    severity: 'CRITICAL',
    confidenceScore: 94.6,
    mitreAttacks: [
      {
        tactic: 'Command and Control',
        techniqueId: 'T1071.001',
        techniqueName: 'Web Protocols / Jittered Beaconing',
        description: 'Periodic HTTPS traffic with 15% random sleep intervals detected originating from FreeBSD database host.'
      },
      {
        tactic: 'Execution',
        techniqueId: 'T1059.004',
        techniqueName: 'Unix Shell / memfd_create Injection',
        description: 'Intercepted anonymous memory execution without file-backing on Linux worker node.'
      },
      {
        tactic: 'Initial Access',
        techniqueId: 'T1190',
        techniqueName: 'Exploit Public-Facing Application',
        description: 'SYN flood cascade targeting OpenBSD perimeter gateway.'
      }
    ],
    predictiveBehaviorModel: {
      currentKillChainPhase: 'Phase 5: Command & Control Establishment',
      projectedNextPhase: 'Phase 6: Encrypted Exfiltration via Port 443',
      likelihoodOfProgression: 88.4,
      timeToProgressionWindow: '< 3 minutes 45 seconds',
      predictedTargetAssets: [
        'db-core-cluster-01.internal (FreeBSD)',
        'gateway-edge-pf01 (OpenBSD)',
        'k8s-ingress-ebpf-02 (Linux)'
      ],
      behavioralAnomalies: [
        {
          entity: '198.51.100.187',
          baselineProfile: '0.2 conn/min (Historical: Never accessed DMZ)',
          observedDeviation: '142 syn/sec with TCP window size spoofing',
          zScore: 4.82,
          indicator: 'TCP SYN Flood & Ephemeral Port Sweep'
        },
        {
          entity: 'pid:49102 (/usr/bin/python3)',
          baselineProfile: 'Zero spawned outbound sockets during off-hours',
          observedDeviation: 'Established outbound TLS to rogue external endpoint',
          zScore: 3.91,
          indicator: 'Living-off-the-Land Binary Egress'
        }
      ],
      exfiltrationRisk: 'HIGH'
    },
    automatedRemediations: {
      openbsdPf: {
        action: 'Dynamic Ingress Drop & Table Quarantine',
        commands: [
          'pfctl -t bruteforce -T add 198.51.100.187',
          'pfctl -k 198.51.100.187'
        ],
        pfConfSnippet: 'table <bruteforce> persist counters\nblock in quick log (all) from <bruteforce> to any'
      },
      freebsdIpfw: {
        action: 'Dummynet Pipe Blackhole & Table Injection',
        commands: [
          'ipfw table 1 add 198.51.100.187',
          'ipfw add 50 deny all from table(1) to any'
        ],
        tableRule: 'ipfw -q add 50 deny all from table(1) to any'
      },
      linuxNftables: {
        action: 'eBPF XDP Immediate Drop & Netfilter Set Update',
        commands: [
          'nft add element inet filter c2_blacklist { 198.51.100.187 }',
          'bpftool map update name xdp_drop_map key 0x0187 value 0x1'
        ],
        nftRule: 'add rule inet filter input ip saddr @c2_blacklist drop'
      },
      commercialPanOs: {
        action: 'Dynamic Address Group (DAG) External Feed Ingestion',
        cliCommand: 'set address BadActor-198.51.100.187 ip-netmask 198.51.100.187/32\nset tag "AutoBlock-AI" color color1\ncommit',
        panOsXml: '<entry name="AegisCore-AutoBlock"><action>deny</action><source><member>AutoBlock-AI</member></source></entry>'
      },
      edrResponse: {
        action: 'Quarantine & Host Isolation',
        targetProcessOrHost: 'Host: lin-worker-node-04 (IP: 10.200.4.19), Target PID: 49102',
        forensicSnapshot: 'Memory dump captured at /var/log/aegis_forensics/snap_49102.raw; network stack quarantined to isolated VLAN 999.'
      }
    },
    executiveSummary: 'AI Telemetry Engine identified active synchronized beaconing coupled with credential harvesting attempts across edge and backend nodes. Automated quarantine rules were calculated across OpenBSD PF, FreeBSD IPFW, and Linux nftables with zero false-positive disruption to operational production traffic.',
    aiAgentRationale: 'Instantaneous border drop at layer 3 via OpenBSD and Linux nftables preempts outbound staging without terminating legitimate SSL handshakes. EDR host isolation localizes lateral spread.'
  });

  // Sync URL hash for clean separation between Marketing Landing Page and SOC App
  useEffect(() => {
    const onHashChange = () => {
      const next = getInitialRoute();
      setViewMode(next.viewMode);
      if (next.viewMode === 'app') {
        setActiveTab(next.tab);
      }
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const handleLaunchApp = (targetTab: AppNavTab = 'overview') => {
    setPreviousTab(null);
    setActiveTab(targetTab);
    setViewMode('app');
    if (typeof window !== 'undefined') {
      window.location.hash = `#/app/${targetTab}`;
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  };

  const handleOpenPresentation = (slideIndex = 0) => {
    setPresentationSlideIdx(slideIndex);
    setIsPresentationOpen(true);
  };

  const handleClosePresentation = () => {
    setIsPresentationOpen(false);
    if (typeof window !== 'undefined' && window.location.hash.startsWith('#/presentation')) {
      window.location.hash = viewMode === 'app' ? `#/app/${activeTab}` : '#/';
    }
  };

  const handleReturnToLanding = () => {
    setViewMode('landing');
    if (typeof window !== 'undefined') {
      window.location.hash = '#/';
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  };

  const handleSetActiveTab = (tab: AppNavTab) => {
    if (tab !== activeTab) {
      setPreviousTab(activeTab);
    }
    setActiveTab(tab);
    if (typeof window !== 'undefined' && viewMode === 'app') {
      window.location.hash = `#/app/${tab}`;
    }
  };

  // Background Telemetry Stream Simulation (active when inside SOC App)
  useEffect(() => {
    if (!isStreaming || viewMode !== 'app') return;

    const intervalMs = Math.max(800, 2400 / streamSpeed);

    const timer = setInterval(() => {
      const now = new Date();
      const timeStr = now.toTimeString().split(' ')[0] + '.' + String(now.getMilliseconds()).padStart(3, '0');

      const platforms = ['OpenBSD', 'FreeBSD', 'Linux', 'PaloAlto', 'Fortinet', 'EDR', 'OpenHSM'] as const;
      const selectedPlat = platforms[Math.floor(Math.random() * platforms.length)];
      
      let device = 'obsd-gw-edge-alpha';
      let proto: 'TCP' | 'UDP' | 'TLS' | 'DNS' | 'SSH' = 'TCP';
      let action: 'PASS' | 'BLOCK' | 'ALERT' = 'PASS';
      let severity: 'info' | 'low' | 'medium' | 'high' | 'critical' = 'info';
      let msg = 'Stateful packet flow validated';
      let srcIp = `192.168.${Math.floor(Math.random() * 20)}.${Math.floor(Math.random() * 250) + 1}`;
      let srcPort = Math.floor(Math.random() * 40000) + 1024;
      let dstIp = '10.200.0.1';
      let dstPort = 443;
      let anomalyDelta = 0.05;
      let mitreTactic: string | undefined;
      let mitreTechnique: string | undefined;

      if (selectedPlat === 'OpenBSD') {
        device = 'obsd-gw-edge-alpha';
        proto = 'TCP';
        if (Math.random() > 0.6) {
          action = 'BLOCK';
          severity = 'high';
          msg = 'pflog0: packet dropped by rule 14 [table <bruteforce>]: connection rate ceiling breached';
          srcIp = '198.51.100.187';
          anomalyDelta = 3.8;
          mitreTactic = 'Initial Access';
          mitreTechnique = 'T1190 - Exploit Public-Facing Application';
        } else {
          msg = 'pf pass in quick on egress: state evaluated (flags S/SA synproxy)';
        }
      } else if (selectedPlat === 'FreeBSD') {
        device = 'fbsd-router-dummynet';
        proto = 'TCP';
        if (Math.random() > 0.65) {
          action = 'BLOCK';
          severity = 'medium';
          msg = 'ipfw rule 50: deny ip from table(1) [Blackhole enforced]';
          anomalyDelta = 2.4;
        } else {
          msg = 'ipfw pipe 1 dummynet: traffic shaped within bandwidth ceiling 20Mbit/s';
        }
      } else if (selectedPlat === 'Linux') {
        device = 'lin-ebpf-nft-node01';
        proto = 'TLS';
        if (Math.random() > 0.7) {
          action = 'BLOCK';
          severity = 'high';
          msg = 'eBPF XDP hook: kernel bypass drop matched @c2_blacklist (185.220.101.5)';
          srcIp = '10.200.4.19';
          dstIp = '185.220.101.5';
          dstPort = 8443;
          anomalyDelta = 3.9;
          mitreTactic = 'Command and Control';
          mitreTechnique = 'T1071.001 - Application Layer Protocol: Web Protocols';
        } else {
          msg = 'nftables inet filter: ct state established,related accept';
        }
      } else if (selectedPlat === 'PaloAlto') {
        device = 'pa-5450-perimeter-core';
        proto = 'TLS';
        if (Math.random() > 0.7) {
          action = 'ALERT';
          severity = 'high';
          msg = 'Palo Alto App-ID: ssl session inspected, Threat ID 91021 flagged (c2-relay.edge-sync[.]net)';
          srcIp = '198.51.100.187';
          anomalyDelta = 3.2;
          mitreTactic = 'Command and Control';
          mitreTechnique = 'T1071 - Standard Application Layer Protocol';
        } else {
          msg = 'PAN-OS policy: allow ssl-decrypt to web-tier (Security Zone Trust)';
        }
      } else if (selectedPlat === 'OpenHSM') {
        device = Math.random() > 0.45 ? 'oss-hsm-eu-vault01' : 'oss-hsm-ha-standby02';
        proto = 'TLS';
        srcIp = '10.200.9.42';
        dstIp = '10.200.9.10';
        dstPort = 1792;
        const roll = Math.random();
        if (roll > 0.68) {
          action = 'ALERT';
          severity = 'critical';
          msg = 'Open-Source HSM (Nitrokey NetHSM / CrypTech) [Slot 0]: PED tamper alarm / Crypto Officer PKCS#11 C_Login lockout warning (8/10 failed attempts before zeroization)';
          anomalyDelta = 5.18;
          mitreTactic = 'Credential Access';
          mitreTechnique = 'T1110.001 - Brute Force: Password Guessing';
        } else if (roll > 0.35) {
          action = 'ALERT';
          severity = 'high';
          msg = 'Open-Source HSM (Nitrokey NetHSM / CrypTech) HA [EU-PQC-HA01]: NTLS client cert pinning mismatch & PKCS#11 ML-KEM-1024 key-wrap timeout (>850ms)';
          anomalyDelta = 3.85;
          mitreTactic = 'Impact';
          mitreTechnique = 'T1489 - Service Stop';
        } else {
          msg = 'Open-Source HSM (Nitrokey NetHSM / CrypTech): FIPS 140-3 L3 partition heartbeat nominal (thermal 41°C · battery OK)';
        }
      } else {
        device = 'edr-lin-k8s01';
        proto = 'TCP';
        if (Math.random() > 0.78) {
          action = 'ALERT';
          severity = 'high';
          msg = 'EDR LSM tracepoint: ptrace syscall monitored on worker thread (sha256:9f84b2c1e04a...d712)';
          srcIp = '10.200.4.19';
          anomalyDelta = 4.1;
          mitreTactic = 'Privilege Escalation';
          mitreTechnique = 'T1055.008 - Ptrace System Calls';
        } else {
          msg = 'Capsicum pledge/unveil audit passed cleanly for system daemon';
        }
      }

      const newEvent: TelemetryEvent = {
        id: 'evt-' + Math.floor(10000 + Math.random() * 90000),
        timestamp: timeStr,
        device,
        platform: selectedPlat,
        severity,
        srcIp,
        srcPort,
        dstIp,
        dstPort,
        proto,
        action,
        message: msg,
        mitreTactic,
        mitreTechnique,
        anomalyDelta,
      };

      setTelemetryEvents(prev => [newEvent, ...prev.slice(0, 150)]);

      // Increment drop stats on firewalls
      if (action === 'BLOCK') {
        setFirewalls(prev => prev.map(f => {
          if (f.name === device) {
            return { ...f, blockedToday: f.blockedToday + 1 };
          }
          return f;
        }));
      }

      // Update AI Telemetry Agent event counter
      setAiAgents(prev => prev.map(a => {
        if (a.role === 'Log & Packet Collector') {
          return { ...a, eventsProcessed: a.eventsProcessed + 1 };
        }
        return a;
      }));
    }, intervalMs);

    return () => clearInterval(timer);
  }, [isStreaming, streamSpeed, viewMode]);

  // Handler: Run AI Threat Sweep with Gemini API Backend
  const handleTriggerThreatSweep = async () => {
    setIsAnalyzing(true);
    try {
      const response = await fetch('/api/gemini/analyze-telemetry', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          logs: telemetryEvents.slice(0, 15),
          packets: telemetryEvents.slice(0, 10),
          anomalies: [
            {
              entity: '198.51.100.187',
              observedDeviation: '142 syn/sec with TCP window spoofing',
              zScore: 4.82,
            },
            {
              entity: 'pid:49102 (/usr/bin/python3)',
              observedDeviation: 'Outbound socket established to known C2 node',
              zScore: 3.91,
            }
          ],
          fleetScope: 'Full Multi-OS Enterprise Demarcation',
        }),
      });

      if (response.ok) {
        const data = await response.json();
        setLatestAnalysis(data);

        // Update agents
        setAiAgents(prev => prev.map(a => {
          if (a.role === 'Predictive Behavioral Modeler') {
            return {
              ...a,
              lastAction: `Recalculated trajectory (${data.predictiveBehaviorModel?.timeToProgressionWindow} window, ${data.confidenceScore}% confidence)`,
              eventsProcessed: a.eventsProcessed + 140,
              modelConfidence: data.confidenceScore,
            };
          }
          if (a.role === 'Deep Threat Hunter') {
            return {
              ...a,
              lastAction: `Correlated ${data.mitreAttacks?.length || 3} MITRE tactics with active packet flows`,
              eventsProcessed: a.eventsProcessed + 80,
            };
          }
          return a;
        }));

        // If Autonomous Mode is enabled, automatically execute the active playbook
        if (isAutonomousMode) {
          executePlaybookRemediation(activePlaybookId);
        }
      }
    } catch (err) {
      console.error('Failed to analyze telemetry via Gemini:', err);
    } finally {
      setIsAnalyzing(false);
    }
  };

  // Helper: Execute a specific playbook
  const executePlaybookRemediation = (playbookIdToRun: string) => {
    setIsSoarExecuting(true);
    const targetThreatIp = '198.51.100.187';

    setTimeout(() => {
      // 1. Inject IP into OpenBSD PF table <bruteforce> & Linux set @c2_blacklist
      setFirewalls(prev => prev.map(f => {
        if (f.activeDynamicTables.length > 0) {
          const updatedTables = f.activeDynamicTables.map((t, i) => {
            if (i === 0 && !t.sampleEntries.includes(targetThreatIp)) {
              return {
                ...t,
                entryCount: t.entryCount + 1,
                sampleEntries: [targetThreatIp, ...t.sampleEntries],
              };
            }
            return t;
          });
          return { ...f, activeDynamicTables: updatedTables };
        }
        return f;
      }));

      // 2. Quarantine compromised EDR hosts
      setEdrSensors(prev => prev.map(s => {
        if (s.hostname.includes('k8s-node-worker-09') || s.hostname.includes('fbsd-postgres')) {
          return { ...s, status: 'quarantined', anomalyScore: 10 };
        }
        return s;
      }));

      // 3. Mark selected playbook steps as completed
      setPlaybooks(prev => prev.map(pb => {
        if (pb.playbookId === playbookIdToRun) {
          return {
            ...pb,
            steps: pb.steps.map(s => ({
              ...s,
              status: 'completed',
              logOutput: `[SUCCESS] ${s.targetPlatform} synchronized: rule verified (exit code 0)`,
            })),
          };
        }
        return pb;
      }));

      setIsSoarExecuting(false);
    }, 1200);
  };

  // Handler: Execute Multi-Firewall SOAR Remediation
  const handleExecuteSoarRemediation = () => {
    const activePb = playbooks.find((pb) => pb.playbookId === activePlaybookId);
    appendComplianceAuditEntry({
      actionType: 'PLAYBOOK_EXECUTION',
      actorType: isAutonomousMode ? 'AI_AGENT' : 'SOC_ENGINEER',
      actorId: isAutonomousMode ? 'AI-AGENT-SOAR-01' : activeSocActor.actorId,
      actorName: isAutonomousMode
        ? 'AegisCore Autonomous Responder'
        : activeSocActor.actorName,
      targetAsset: activePb ? `${activePb.playbookId} (${activePb.title})` : activePlaybookId,
      summary: `Executed full automated SOAR containment playbook across multi-OS firewall and EDR telemetry layers.`,
      complianceRef: 'DORA Art. 17 · ARTEX-DC-03',
      outcome: 'ENFORCED',
    });
    executePlaybookRemediation(activePlaybookId);
  };

  // Handler: Automated Isolation Playbook Trigger for Firmware Tamper Quarantine
  const handleQuarantineFirmwareAsset = (request: QuarantineAssetRequest): string => {
    const playbookId = `PB-ISO-${request.assetId.replace(/[^a-zA-Z0-9]/g, '').toUpperCase().slice(0, 10)}`;
    const nowIso = new Date().toISOString();
    const rawSteps = buildIsolationPlaybookSteps(request);

    const isolationPlaybook: SoarPlaybook = {
      playbookId,
      title: `Firmware Tamper Isolation — ${request.assetName}`,
      scenarioType: 'ransomware_lateral',
      objective: `Immediately quarantine ${request.assetName} (${request.hardwareModel}, ${request.firmwareVersion}) following SBOM SHA-256 firmware hash mismatch detection.`,
      triggerCondition: `Observed SHA-256 (${request.observedSha256.slice(0, 14)}...) != Trusted SBOM Hash (${request.trustedSha256.slice(0, 14)}...)`,
      autoExecuteOnScore: 95,
      estimatedContainmentSeconds: 8,
      mitreCoverage: ['T1542.001 (System Firmware)', 'T1195.003 (Compromise Hardware Supply Chain)', 'T1014 (Rootkit)'],
      lastExecutionTimestamp: nowIso,
      executionStatus: 'completed',
      steps: rawSteps.map((s) => ({
        stepNumber: s.stepNumber,
        phase: s.phase,
        name: s.name,
        targetPlatform: s.targetPlatform,
        executionType: 'Automated',
        command: s.command,
        expectedOutcome: `Device ${request.assetName} isolated to Quarantine VLAN 999 with cryptographic evidence sealed.`,
        rollbackAction: `Re-flash verified golden firmware image matching SHA-256 ${request.trustedSha256.slice(0, 16)}... and release from VLAN 999.`,
        status: 'completed',
        logOutput: s.result,
      })),
    };

    // 1. Register & select the device-specific isolation playbook in SOAR Agent Center
    setPlaybooks((prev) => {
      const filtered = prev.filter((pb) => pb.playbookId !== playbookId);
      return [isolationPlaybook, ...filtered];
    });
    setActivePlaybookId(playbookId);

    // 2. Isolate EDR sensor or inject peer firewall containment entry
    appendComplianceAuditEntry({
      actionType: 'QUARANTINE_ACTION',
      actorType: 'AI_AGENT',
      actorId: 'AI-AGENT-SOAR-01',
      actorName: 'AegisCore Autonomous Responder',
      targetAsset: `${request.assetName} (${request.hardwareModel})`,
      summary: `Triggered firmware tamper isolation playbook ${playbookId} following SHA-256 SBOM mismatch detection.`,
      complianceRef: 'SecNumCloud 3.2 · NIST SP 800-193',
      outcome: 'ENFORCED',
    });
    if (request.assetKind === 'EDR_SENSOR') {
      setEdrSensors((prev) =>
        prev.map((s) =>
          s.id === request.assetId
            ? { ...s, status: 'quarantined', anomalyScore: 5 }
            : s
        )
      );
    } else {
      const quarantineToken = `quarantine:${request.assetName}`;
      setFirewalls((prev) =>
        prev.map((fw) => {
          if (fw.activeDynamicTables.length === 0) return fw;
          const updatedTables = fw.activeDynamicTables.map((t, idx) => {
            if (idx === 0 && !t.sampleEntries.includes(quarantineToken)) {
              return {
                ...t,
                entryCount: t.entryCount + 1,
                sampleEntries: [quarantineToken, ...t.sampleEntries],
              };
            }
            return t;
          });
          return { ...fw, activeDynamicTables: updatedTables };
        })
      );

      setLifecycleAssets((prev) =>
        prev.map((a) =>
          a.id === request.assetId
            ? { ...a, updateCycleStatus: 'Quarantined (VLAN 999)' }
            : a
        )
      );
    }

    // 3. Emit a CRITICAL QUARANTINE event to the live SOC telemetry stream
    const tamperEvent: TelemetryEvent = {
      id: `evt-tamper-${Date.now()}`,
      timestamp: nowIso,
      device: request.assetName,
      platform: request.assetKind === 'EDR_SENSOR' ? 'EDR' : 'OpenBSD',
      severity: 'critical',
      srcIp: '10.99.9.1',
      srcPort: 443,
      dstIp: '10.0.0.1',
      dstPort: 8443,
      proto: 'TLS',
      action: 'QUARANTINE',
      message: `Firmware tamper detected on ${request.assetName} (${request.firmwareVersion}). Automated isolation playbook ${playbookId} quarantined device to VLAN 999.`,
      mitreTactic: 'Persistence / Supply Chain',
      mitreTechnique: 'T1542.001',
      anomalyDelta: 96,
    };
    setTelemetryEvents((prev) => [tamperEvent, ...prev].slice(0, 120));

    return playbookId;
  };

  // Handler: Inject Real-World Attack Scenarios with Autonomous Playbook Trigger
  const handleInjectScenario = (scenarioId: string) => {
    const sc = ATTACK_SCENARIOS.find(s => s.id === scenarioId);
    if (!sc) return;

    // Switch active playbook to linked scenario playbook
    if (sc.linkedPlaybookId) {
      setActivePlaybookId(sc.linkedPlaybookId);
    }

    const burstEvents: TelemetryEvent[] =
      scenarioId === 'scenario-luna-hsm-fault'
        ? [
            {
              id: 'evt-hsm-' + Math.floor(1000 + Math.random() * 9000),
              timestamp:
                new Date().toTimeString().split(' ')[0] +
                '.' +
                String(Math.floor(Math.random() * 900)).padStart(3, '0'),
              device: 'oss-hsm-eu-vault01',
              platform: 'OpenHSM',
              severity: 'critical',
              srcIp: '10.200.9.42',
              srcPort: 51910,
              dstIp: '10.200.9.10',
              dstPort: 1792,
              proto: 'TLS',
              action: 'ALERT',
              message:
                'Open-Source HSM (Nitrokey NetHSM / CrypTech) [Slot 0 · Sovereign-PQC-Root]: PED tamper pre-trip & repeated PKCS#11 C_Login failures approaching zeroization (8/10)',
              mitreTactic: 'Credential Access',
              mitreTechnique: 'T1110.001 - Brute Force: Password Guessing',
              anomalyDelta: 5.32,
            },
            {
              id: 'evt-hsm-' + Math.floor(1000 + Math.random() * 9000),
              timestamp:
                new Date().toTimeString().split(' ')[0] +
                '.' +
                String(Math.floor(Math.random() * 900)).padStart(3, '0'),
              device: 'oss-hsm-ha-standby02',
              platform: 'OpenHSM',
              severity: 'high',
              srcIp: '10.200.9.11',
              srcPort: 1792,
              dstIp: '10.200.9.10',
              dstPort: 1792,
              proto: 'TLS',
              action: 'ALERT',
              message:
                'Open-Source HSM (Nitrokey NetHSM / CrypTech) HA [EU-PQC-HA01]: NTLS mutual-TLS cert mismatch & HA quorum split-brain degraded ML-DSA-65 signing',
              mitreTactic: 'Impact',
              mitreTechnique: 'T1489 - Service Stop',
              anomalyDelta: 4.15,
            },
          ]
        : sc.targetIps.flatMap((ip, i) => [
            {
              id: 'evt-atk-' + Math.floor(1000 + Math.random() * 9000),
              timestamp:
                new Date().toTimeString().split(' ')[0] +
                '.' +
                String(Math.floor(Math.random() * 900)).padStart(3, '0'),
              device: 'obsd-gw-edge-alpha',
              platform: 'OpenBSD',
              severity: sc.severity === 'CRITICAL' ? 'critical' : 'high',
              srcIp: ip,
              srcPort: 54100 + i,
              dstIp: '198.51.100.1',
              dstPort: 443,
              proto: 'TCP',
              action: 'BLOCK',
              message: `pflog0: [${sc.title}] matched overload rule: dynamic rate limit tripped`,
              mitreTechnique: sc.mitre[0],
              anomalyDelta: 4.82,
            },
            {
              id: 'evt-atk-' + Math.floor(1000 + Math.random() * 9000),
              timestamp:
                new Date().toTimeString().split(' ')[0] +
                '.' +
                String(Math.floor(Math.random() * 900)).padStart(3, '0'),
              device: 'lin-ebpf-nft-node01',
              platform: 'Linux',
              severity: sc.severity === 'CRITICAL' ? 'critical' : 'high',
              srcIp: '10.200.4.19',
              srcPort: 49100 + i,
              dstIp: ip,
              dstPort: 8443,
              proto: 'TLS',
              action: 'ALERT',
              message: `eBPF tracepoint alert: anomalous socket connection during [${sc.title}]`,
              mitreTechnique: sc.mitre[1] || sc.mitre[0],
              anomalyDelta: 4.1,
            },
          ]);

    setTelemetryEvents(prev => [...burstEvents, ...prev.slice(0, 150)]);

    // Trigger AI Behavioral analysis & autonomous response
    handleTriggerThreatSweep();
  };

  // Handler: Coordinated Pan-European Threat Surge + Transatlantic/Caribbean NAP Failover Drill
  const handleSimulateEuropeSurge = () => {
    const now = new Date();
    const ts = now.toTimeString().split(' ')[0] + '.142';
    const surgeEvents: TelemetryEvent[] = [
      {
        id: `evt-eu-fra-${Date.now()}`,
        timestamp: ts,
        device: 'obsd-gw-edge-alpha',
        platform: 'OpenBSD',
        severity: 'critical',
        srcIp: '185.220.101.44',
        srcPort: 51922,
        dstIp: '198.51.100.1',
        dstPort: 179,
        proto: 'TCP',
        action: 'BLOCK',
        message: 'pflog0 [DE-CIX Frankfurt]: Coordinated pan-European BGP prefix hijack & SYN burst dropped by <bruteforce>',
        mitreTechnique: 'T1498',
        anomalyDelta: 5.4,
      },
      {
        id: `evt-eu-par-${Date.now() + 1}`,
        timestamp: ts,
        device: 'lin-ebpf-nft-node01',
        platform: 'Linux',
        severity: 'critical',
        srcIp: '91.240.118.172',
        srcPort: 44108,
        dstIp: '10.200.4.19',
        dstPort: 443,
        proto: 'TLS',
        action: 'BLOCK',
        message: 'eBPF XDP [Paris ANSSI DC]: Fileless memfd_create loader intercepted at kernel LSM hook',
        mitreTechnique: 'T1059.004',
        anomalyDelta: 5.1,
      },
      {
        id: `evt-eu-lon-${Date.now() + 2}`,
        timestamp: ts,
        device: 'pa-5450-perimeter-core',
        platform: 'PaloAlto',
        severity: 'critical',
        srcIp: '194.26.135.88',
        srcPort: 60211,
        dstIp: '10.200.8.40',
        dstPort: 8443,
        proto: 'TLS',
        action: 'ALERT',
        message: 'PAN-OS [London DORA Core]: Synchronized SWIFT/SEPA clearing API credential spray flagged',
        mitreTechnique: 'T1071.001',
        anomalyDelta: 4.9,
      },
      {
        id: `evt-eu-ams-${Date.now() + 3}`,
        timestamp: ts,
        device: 'fbsd-router-dummynet',
        platform: 'FreeBSD',
        severity: 'high',
        srcIp: '45.142.212.61',
        srcPort: 53,
        dstIp: '10.200.0.10',
        dstPort: 53,
        proto: 'DNS',
        action: 'BLOCK',
        message: 'ipfw [AMS-IX Scrubbing]: 480 Gbps UDP DNS amplification shunted via dummynet blackhole',
        mitreTechnique: 'T1498.002',
        anomalyDelta: 4.5,
      },
      {
        id: `evt-eu-zrh-${Date.now() + 4}`,
        timestamp: ts,
        device: 'zrh-hsm-diode01',
        platform: 'Linux',
        severity: 'critical',
        srcIp: '176.111.174.19',
        srcPort: 50201,
        dstIp: '10.210.1.5',
        dstPort: 502,
        proto: 'TCP',
        action: 'BLOCK',
        message: 'Optical Diode [Zurich OT/SCADA]: Unauthorized Modbus TCP write blocked at L3.5 boundary',
        mitreTechnique: 'T0855',
        anomalyDelta: 5.2,
      },
      {
        id: `evt-nap-gcf-${Date.now() + 5}`,
        timestamp: ts,
        device: 'mia-nap-mi1-xdp01',
        platform: 'Linux',
        severity: 'high',
        srcIp: '185.220.101.44',
        srcPort: 44320,
        dstIp: '198.51.100.77',
        dstPort: 443,
        proto: 'TLS',
        action: 'ALERT',
        message: 'NAP of the Americas MI1 [GCF/SCF/ARCOS-1 Failover]: EU sovereign transatlantic spillover rerouted over ML-KEM-768 PQC tunnel via Guadeloupe CLS',
        mitreTechnique: 'T1565',
        anomalyDelta: 4.2,
      },
    ];

    setTelemetryEvents((prev) => [...surgeEvents, ...prev.slice(0, 145)]);
    setLatestAnalysis((prev) => ({
      ...(prev || {
        mitreAttacks: [],
        predictiveBehaviorModel: {
          currentKillChainPhase: 'Phase 5: Coordinated Multi-Region Disruption',
          projectedNextPhase: 'Phase 6: Clearing & Grid Telemetry Impact',
          likelihoodOfProgression: 92.5,
          timeToProgressionWindow: '< 2 minutes 10 seconds',
          predictedTargetAssets: [],
          behavioralAnomalies: [],
          exfiltrationRisk: 'HIGH' as const,
        },
        automatedRemediations: {
          openbsdPf: { action: '', commands: [], pfConfSnippet: '' },
          freebsdIpfw: { action: '', commands: [], tableRule: '' },
          linuxNftables: { action: '', commands: [], nftRule: '' },
          commercialPanOs: { action: '', cliCommand: '', panOsXml: '' },
          edrResponse: { action: '', targetProcessOrHost: '', forensicSnapshot: '' },
        },
      }),
      incidentId: `INC-EU-SURGE-${String(Date.now()).slice(-4)}`,
      threatClassification: 'Coordinated Pan-European BGP, DDoS & OT/SCADA Surge (Transatlantic GCF/NAP Failover Active)',
      severity: 'CRITICAL',
      confidenceScore: 97.4,
      executiveSummary:
        'Simultaneous high-intensity intrusion probes hit Frankfurt (DE-CIX), Paris (ANSSI Sovereign DC), London (DORA Financial Core), Amsterdam (AMS-IX), and Zurich (OT/SCADA Diode). eBPF/XDP and OpenBSD PF contained ingress drops in <5s while sovereign transatlantic continuity failed over cleanly via Guadeloupe (Global & Southern Caribbean Fiber) and NAP of the Americas (Equinix MI1).',
      aiAgentRationale:
        'Multi-OS border containment paired with RPKI verification and ML-KEM-768 PQC tunnels prevented European clearing/grid disruption and preserved DORA Art. 19 audit evidence.',
    }));
  };

  // Diagnostic Ping Probe Handler
  const handleTriggerPingTest = (deviceId: string) => {
    setIsPinging(true);
    setTimeout(() => {
      setFirewalls(prev => prev.map(f => ({
        ...f,
        latencyMs: Math.max(0.2, parseFloat((Math.random() * 1.8 + 0.4).toFixed(2))),
        packetLossPct: 0.00,
      })));

      setEdrSensors(prev => prev.map(e => ({
        ...e,
        latencyMs: Math.max(0.3, parseFloat((Math.random() * 1.6 + 0.3).toFixed(2))),
        packetLossPct: 0.00,
      })));

      setIsPinging(false);
    }, 800);
  };

  // Unsupervised Model Training Handler
  const handleTrainModel = async (algorithm: UnsupervisedAlgorithm, contaminationRate: number, sigma: number) => {
    await new Promise(r => setTimeout(r, 600));

    setUnsupervisedState(prev => ({
      ...prev,
      algorithm,
      contaminationRate,
      anomalyThresholdSigma: sigma,
      samplesProcessed: prev.samplesProcessed + 10400,
      epochsCompleted: prev.epochsCompleted + 10,
      clusteringScoreSilhouette: parseFloat((0.85 + Math.random() * 0.08).toFixed(3)),
      lastTrainedTimestamp: new Date().toLocaleTimeString(),
      featureBaselines: prev.featureBaselines.map(f => ({
        ...f,
        mean: parseFloat((f.mean * (1 + (Math.random() * 0.04 - 0.02))).toFixed(1)),
        upperThreshold: parseFloat((f.mean + sigma * f.stdDev).toFixed(1)),
        currentObserved: parseFloat((f.mean * (1 + (Math.random() * 0.06 - 0.03))).toFixed(1)),
      })),
    }));

    // Update Predictive Behavioral Agent status
    setAiAgents(prev => prev.map(a => {
      if (a.role === 'Predictive Behavioral Modeler') {
        return {
          ...a,
          lastAction: `Trained ${algorithm} baseline on ${unsupervisedState.samplesProcessed.toLocaleString()} vectors`,
          modelConfidence: 98.4,
        };
      }
      return a;
    }));
  };

  // Dynamic Table Injection / Removal Handlers
  const handleInjectIpToTable = (fwId: string, tableName: string, ip: string) => {
    const targetFw = firewalls.find((f) => f.id === fwId);
    setFirewalls(prev => prev.map(f => {
      if (f.id === fwId) {
        const updated = f.activeDynamicTables.map(t => {
          if (t.tableName === tableName && !t.sampleEntries.includes(ip)) {
            return {
              ...t,
              entryCount: t.entryCount + 1,
              sampleEntries: [ip, ...t.sampleEntries],
            };
          }
          return t;
        });
        return { ...f, activeDynamicTables: updated };
      }
      return f;
    }));
    appendComplianceAuditEntry({
      actionType: 'FIREWALL_RULE_CHANGE',
      ...activeSocActor,
      targetAsset: targetFw ? `${targetFw.id} (${targetFw.name})` : fwId,
      summary: `Injected ${ip} into dynamic firewall table ${tableName}.`,
      complianceRef: 'NIS2 Art. 21 · ARTEX-DC-01',
      outcome: 'ENFORCED',
    });
  };

  const handleRemoveIpFromTable = (fwId: string, tableName: string, ip: string) => {
    const targetFw = firewalls.find((f) => f.id === fwId);
    setFirewalls(prev => prev.map(f => {
      if (f.id === fwId) {
        const updated = f.activeDynamicTables.map(t => {
          if (t.tableName === tableName) {
            return {
              ...t,
              entryCount: Math.max(0, t.entryCount - 1),
              sampleEntries: t.sampleEntries.filter(entry => entry !== ip),
            };
          }
          return t;
        });
        return { ...f, activeDynamicTables: updated };
      }
      return f;
    }));
    appendComplianceAuditEntry({
      actionType: 'FIREWALL_RULE_CHANGE',
      ...activeSocActor,
      targetAsset: targetFw ? `${targetFw.id} (${targetFw.name})` : fwId,
      summary: `Removed ${ip} from dynamic firewall table ${tableName}.`,
      complianceRef: 'SecNumCloud 3.2 · Change Control',
      outcome: 'REVERTED',
    });
  };

  // EDR Sensor Controls
  const handleQuarantineHost = (hostId: string) => {
    const targetHost = edrSensors.find((s) => s.id === hostId);
    setEdrSensors(prev => prev.map(s => {
      if (s.id === hostId) {
        return { ...s, status: 'quarantined', anomalyScore: 5 };
      }
      return s;
    }));
    appendComplianceAuditEntry({
      actionType: 'QUARANTINE_ACTION',
      ...activeSocActor,
      targetAsset: targetHost ? `${targetHost.hostname} (${targetHost.ip})` : hostId,
      summary: `Isolated endpoint sensor into network quarantine containment state.`,
      complianceRef: 'DORA Art. 17 · ARTEX-DC-02',
      outcome: 'ENFORCED',
    });
  };

  const handleReleaseHost = (hostId: string) => {
    setEdrSensors(prev => prev.map(s => {
      if (s.id === hostId) {
        const hasOpenAlerts = s.suspiciousEvents.some(e => e.severity === 'high' || e.severity === 'critical');
        return {
          ...s,
          status: hasOpenAlerts ? 'warning' : 'online',
          anomalyScore: hasOpenAlerts ? 52 : 14,
        };
      }
      return s;
    }));
  };

  const handleKillProcess = (hostId: string, pid: number) => {
    setEdrSensors(prev => prev.map(s => {
      if (s.id === hostId) {
        const updatedTree = updateProcessTreeRecursive(
          s.processTree,
          (node) => node.pid === pid,
          (node) => ({ ...node, status: 'terminated' }),
          true
        );
        const remainingEvents = s.suspiciousEvents.filter(e => e.pid !== pid);
        const nextScore = Math.max(8, s.anomalyScore - 35);
        return {
          ...s,
          processTree: updatedTree,
          suspiciousEvents: remainingEvents,
          anomalyScore: nextScore,
          status: s.status === 'quarantined' ? 'quarantined' : nextScore < 40 ? 'online' : s.status,
        };
      }
      return s;
    }));
  };

  const handleSuspendProcess = (hostId: string, pid: number) => {
    setEdrSensors(prev => prev.map(s => {
      if (s.id === hostId) {
        const updatedTree = updateProcessTreeRecursive(
          s.processTree,
          (node) => node.pid === pid,
          (node) => ({
            ...node,
            status: node.status === 'suspended' ? 'running' : 'suspended',
          }),
          false
        );
        return { ...s, processTree: updatedTree };
      }
      return s;
    }));
  };

  const handleBlockHashFleetWide = (sha256: string, _processName: string) => {
    setEdrSensors(prev => prev.map(s => {
      const existing = s.blockedHashes || [];
      const updatedBlocked = existing.includes(sha256) ? existing : [...existing, sha256];
      const updatedTree = updateProcessTreeRecursive(
        s.processTree,
        (node) => node.sha256 === sha256,
        (node) => ({ ...node, status: 'terminated' }),
        true
      );
      return {
        ...s,
        blockedHashes: updatedBlocked,
        processTree: updatedTree,
      };
    }));
  };

  const handleCaptureMemoryDump = (hostId: string) => {
    const nowTime = new Date().toTimeString().split(' ')[0];
    setEdrSensors(prev => prev.map(s => {
      if (s.id === hostId) {
        const newArtifact = {
          id: `art-${Date.now()}`,
          type: 'RAM_DUMP' as const,
          path: s.os.includes('Windows')
            ? `C:\\ProgramData\\AegisCore\\Forensics\\live_ram_${Date.now().toString().slice(-5)}.dmp`
            : `/var/log/aegis_forensics/live_ram_${s.hostname.split('.')[0]}_${Date.now().toString().slice(-5)}.raw`,
          sizeMb: parseFloat((192 + Math.random() * 128).toFixed(1)),
          sha256: 'a84c91f20b7714de882019cf7712b409a81244ce99018273645510ab92cc8120',
          capturedAt: nowTime,
          analystNote: 'On-demand volatile memory capture triggered from EDR Workbench',
        };
        return {
          ...s,
          forensicArtifacts: [newArtifact, ...s.forensicArtifacts],
        };
      }
      return s;
    }));
  };

  const handleRemediateFim = (hostId: string, fimId: string) => {
    setEdrSensors(prev => prev.map(s => {
      if (s.id === hostId) {
        const updatedFim = s.fimEvents.map(f =>
          f.id === fimId
            ? { ...f, remediated: true, observedHash: f.baselineHash }
            : f
        );
        return {
          ...s,
          fimEvents: updatedFim,
          anomalyScore: Math.max(10, s.anomalyScore - 18),
        };
      }
      return s;
    }));
  };

  const handleToggleEdrPolicy = (hostId: string, policyKey: keyof EdrPreventionPolicy) => {
    setEdrSensors(prev => prev.map(s => {
      if (s.id === hostId) {
        return {
          ...s,
          preventionPolicy: {
            ...s.preventionPolicy,
            [policyKey]: !s.preventionPolicy[policyKey],
          },
        };
      }
      return s;
    }));
  };

  // SOAR Playbook Runner Handlers
  const handleExecutePlaybookStep = (stepNumber: number) => {
    const activePb = playbooks.find((pb) => pb.playbookId === activePlaybookId);
    const stepObj = activePb?.steps.find((s) => s.stepNumber === stepNumber);
    setPlaybooks(prev => prev.map(pb => {
      if (pb.playbookId === activePlaybookId) {
        return {
          ...pb,
          steps: pb.steps.map(s => {
            if (s.stepNumber === stepNumber) {
              return {
                ...s,
                status: 'completed',
                logOutput: `[SUCCESS] ${s.targetPlatform} command executed cleanly (rc=0). Policy verified active.`,
              };
            }
            return s;
          }),
        };
      }
      return pb;
    }));
    appendComplianceAuditEntry({
      actionType: 'PLAYBOOK_EXECUTION',
      ...activeSocActor,
      targetAsset: activePb ? `${activePb.playbookId} · Step ${stepNumber}` : `${activePlaybookId} · Step ${stepNumber}`,
      summary: stepObj
        ? `Executed playbook step "${stepObj.name}" on ${stepObj.targetPlatform} (rc=0).`
        : `Executed playbook step #${stepNumber} cleanly.`,
      complianceRef: 'DORA Art. 17 · SOAR Audit',
      outcome: 'ENFORCED',
    });
  };

  const handleRollbackStep = (stepNumber: number) => {
    setPlaybooks(prev => prev.map(pb => {
      if (pb.playbookId === activePlaybookId) {
        return {
          ...pb,
          steps: pb.steps.map(s => {
            if (s.stepNumber === stepNumber) {
              return {
                ...s,
                status: 'pending',
                logOutput: `[ROLLBACK] Reverted via command: ${s.rollbackAction}`,
              };
            }
            return s;
          }),
        };
      }
      return pb;
    }));
  };

  const handleGenerateCustomPlaybook = async (scenario: string) => {
    try {
      const res = await fetch('/api/gemini/generate-playbook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ threatScenario: scenario }),
      });
      if (res.ok) {
        const newPlaybook = await res.json();
        setPlaybooks(prev => [newPlaybook, ...prev]);
        setActivePlaybookId(newPlaybook.playbookId);
      }
    } catch (err) {
      console.error('Error generating custom playbook:', err);
    }
  };

  const handleConvertRule = async (intent: string, srcIp?: string, port?: string, proto?: string) => {
    const res = await fetch('/api/gemini/convert-rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ intent, sourceIp: srcIp, targetPort: port, protocol: proto }),
    });
    return await res.json();
  };

  const handleDeployRuleToProduction = (platform: string, rule: string) => {
    setIsDeploying(true);
    setTimeout(() => {
      setFirewalls(prev => prev.map(f => {
        const matches = f.name.toLowerCase().includes(platform.toLowerCase().split(' ')[0]) ||
          (platform.includes('OpenBSD') && f.type === 'openbsd_pf') ||
          (platform.includes('FreeBSD') && f.type === 'freebsd_ipfw') ||
          (platform.includes('Linux') && f.type === 'linux_nftables') ||
          (platform.includes('Palo') && f.type === 'palo_alto');

        if (matches) {
          return {
            ...f,
            activeRulesCount: f.activeRulesCount + 1,
            configPreview: `# [PRE-FLIGHT VERIFIED VIA SANDBOX]\n${rule}\n\n` + f.configPreview,
          };
        }
        return f;
      }));
      setIsDeploying(false);
    }, 600);
  };

  const handleAddAssetToLifecycle = (newAsset: FirewallAssetLifecycle) => {
    setLifecycleAssets(prev => [newAsset, ...prev]);
  };

  if (viewMode === 'landing') {
    return (
      <Suspense
        fallback={
          <div className="min-h-screen bg-slate-950 text-slate-200 flex items-center justify-center">
            <div className="flex items-center gap-3 px-4 py-2.5 rounded-lg border border-slate-800 bg-slate-900/90 text-xs font-mono">
              <Loader2 className="w-4 h-4 text-cyan-400 animate-spin" />
              <span>Initializing AegisCore Command Platform...</span>
            </div>
          </div>
        }
      >
        <LandingPage
          onLaunchApp={handleLaunchApp}
          onOpenPresentation={handleOpenPresentation}
        />
        {isPresentationOpen && (
          <ExecutivePresentationDeck
            initialSlideIndex={presentationSlideIdx}
            onClose={handleClosePresentation}
            onJumpToModule={(tab) => {
              handleClosePresentation();
              handleLaunchApp(tab);
            }}
          />
        )}
      </Suspense>
    );
  }

  const contextEntityLabel =
    activeTab === 'firewalls'
      ? firewalls.find((f) => f.id === selectedFwId)?.name || null
      : activeTab === 'edr'
      ? edrSensors.find((s) => s.id === selectedSensorId)?.hostname || null
      : activeTab === 'predictive'
      ? latestAnalysis?.incidentId || null
      : activeTab === 'soar'
      ? activePlaybookId || null
      : null;

  return (
    <>
      {isPresentationOpen && (
        <Suspense fallback={null}>
          <ExecutivePresentationDeck
            initialSlideIndex={presentationSlideIdx}
            onClose={handleClosePresentation}
            onJumpToModule={(tab) => {
              handleClosePresentation();
              handleSetActiveTab(tab);
            }}
          />
        </Suspense>
      )}
      <TopNav
        activeTab={activeTab}
        setActiveTab={handleSetActiveTab}
        onOpenRuleSynthesizer={() => setIsRuleConverterOpen(true)}
        onOpenExportReport={() => setIsExportReportOpen(true)}
        onOpenComplianceArtifacts={() => setIsComplianceArtifactsOpen(true)}
        onTriggerThreatSweep={handleTriggerThreatSweep}
        onReturnToLanding={handleReturnToLanding}
        onOpenPresentation={() => handleOpenPresentation(0)}
        isAnalyzing={isAnalyzing}
        firewalls={firewalls}
        edrSensors={edrSensors}
        lifecycleAssets={lifecycleAssets}
        telemetryEvents={telemetryEvents}
        latestAnalysis={latestAnalysis}
        playbooks={playbooks}
        onSelectFirewall={(fwId) => {
          setSelectedFwId(fwId);
          handleSetActiveTab('firewalls');
        }}
        onSelectSensor={(sensorId) => {
          setSelectedSensorId(sensorId);
          handleSetActiveTab('edr');
        }}
        onSelectPlaybook={(playbookId) => {
          setActivePlaybookId(playbookId);
          handleSetActiveTab('soar');
        }}
        infoconLevel={infoconLevel}
      >
        {/* Main Content Workspace */}
        <main className="flex-1 max-w-[1600px] w-full mx-auto p-4 sm:p-6 lg:p-8 space-y-6">
          <WorkspaceBreadcrumb
            activeTab={activeTab}
            previousTab={previousTab}
            onNavigateTab={handleSetActiveTab}
            contextEntityLabel={contextEntityLabel}
          />
          <Suspense
            fallback={
              <div className="min-h-[360px] rounded-xl border border-slate-800 bg-slate-900/60 flex items-center justify-center">
                <div className="flex items-center gap-3 text-xs font-mono text-slate-300">
                  <Loader2 className="w-4 h-4 text-cyan-400 animate-spin" />
                  <span>Loading security workspace module...</span>
                </div>
              </div>
            }
          >
        {activeTab === 'overview' && (
          <SocOverview
            firewalls={firewalls}
            edrSensors={edrSensors}
            telemetryEvents={telemetryEvents}
            latestAnalysis={latestAnalysis}
            playbooks={playbooks}
            aiAgents={aiAgents}
            isAutonomousMode={isAutonomousMode}
            onInjectScenario={handleInjectScenario}
            onExecuteSoarRemediation={handleExecuteSoarRemediation}
            onViewFirewall={(id) => {
              setSelectedFwId(id);
              handleSetActiveTab('firewalls');
            }}
            onViewEdr={(id) => {
              setSelectedSensorId(id);
              handleSetActiveTab('edr');
            }}
            onNavigateTab={handleSetActiveTab}
            onOpenVxlanGeneveRfc={() => {
              setTopologySubView('vxlan_geneve');
              handleSetActiveTab('topology');
            }}
            onOpenComplianceArtifacts={() => setIsComplianceArtifactsOpen(true)}
            isSoarExecuting={isSoarExecuting}
          />
        )}

        {activeTab === 'military_defense' && (
          <MilitaryDefenseCommandView
            infoconLevel={infoconLevel}
            onChangeInfoconLevel={handleChangeInfoconLevel}
            isAutonomousMode={isAutonomousMode}
            onToggleAutonomousMode={handleToggleAutonomousMode}
            onExecuteSoarRemediation={handleExecuteSoarRemediation}
            isSoarExecuting={isSoarExecuting}
            latestAnalysis={latestAnalysis}
            telemetryEvents={telemetryEvents}
            firewalls={firewalls}
            edrSensors={edrSensors}
            onQuarantineIp={(ip) =>
              handleInjectIpToTable('fw-openbsd-01', '<bruteforce>', ip)
            }
            onNavigateTab={handleSetActiveTab}
          />
        )}

        {activeTab === 'cti_maps' && (
          <div className="space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h1 className="text-xl font-bold text-slate-100">
                  {ctiMapSubView === 'cti_intelligence'
                    ? 'Global CTI Intelligence Map — Attribution & Source Clustering'
                    : 'Global Geo-Heatmap, Subsea Cables & Sovereign Geo-Fence Monitor'}
                </h1>
                <p className="text-xs text-slate-400 mt-0.5">
                  {ctiMapSubView === 'cti_intelligence'
                    ? 'D3.js global threat actor attribution and localized ASN attack clustering mapped onto AegisCore-monitored sovereign infrastructure.'
                    : '3D globe & geo-heatmap tracking active sovereign geo-fence violations, satellite links, and GCF/ARCOS-1 subsea routes.'}
                </p>
              </div>
              <div className="inline-flex p-1 bg-slate-900 border border-slate-800 rounded-lg font-mono text-xs shrink-0 self-start">
                <button
                  type="button"
                  onClick={() => setCtiMapSubView('cti_intelligence')}
                  className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    ctiMapSubView === 'cti_intelligence'
                      ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Global CTI Intelligence Map (D3)
                </button>
                <button
                  type="button"
                  onClick={() => setCtiMapSubView('geo_heatmap')}
                  className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    ctiMapSubView === 'geo_heatmap'
                      ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Geo-Heatmap &amp; Geo-Fence Globe
                </button>
              </div>
            </div>

            {ctiMapSubView === 'cti_intelligence' ? (
              <GlobalCtiIntelligenceMap
                telemetryEvents={telemetryEvents}
                onQuarantineIp={(ip) =>
                  handleInjectIpToTable('fw-openbsd-01', '<bruteforce>', ip)
                }
              />
            ) : (
              <GlobalThreatGeoHeatmap
                telemetryEvents={telemetryEvents}
                isStandalone={true}
                onNavigateToInfraStatus={() => handleSetActiveTab('infra_status')}
              />
            )}
          </div>
        )}

        {activeTab === 'infra_status' && (
          <div className="space-y-4">
            <GlobalInfrastructureStatus
              onNavigateToMap={() => handleSetActiveTab('cti_maps')}
              onSelectZoneOnMap={() => {
                handleSetActiveTab('cti_maps');
              }}
            />
          </div>
        )}

        {activeTab === 'threat_intel' && (
          <div className="space-y-4">
            <ThreatIntelFeed
              telemetryEvents={telemetryEvents}
              firewalls={firewalls}
              edrSensors={edrSensors}
              globalDenyList={globalDenyList}
              onAddToGlobalDenyList={handleAddToGlobalDenyList}
              onRemoveFromGlobalDenyList={handleRemoveFromGlobalDenyList}
              onSyncAllPerimeterFirewalls={handleSyncAllPerimeterFirewalls}
              onQuarantineIp={(ip) => {
                handleInjectIpToTable('fw-openbsd-01', '<bruteforce>', ip);
              }}
              onOpenOssAudit={() => handleSetActiveTab('oss_sbom')}
            />
          </div>
        )}

        {activeTab === 'dark_web_intel' && (
          <div className="space-y-4">
            <DarkWebThreatIntel />
          </div>
        )}

        {activeTab === 'topology' && (
          <div className="space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div>
                <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
                  {topologySubView === 'threat_heatmap'
                    ? 'Global Network Topology & Real-Time Threat Density Heatmap'
                    : topologySubView === 'microsegmentation'
                    ? '4-Domain Microsegmentation Topology: IT, Datacenters, DMZ & OT/ICS'
                    : topologySubView === 'dark_fiber_resiliency'
                    ? 'Dark Fiber Resiliency Topology — DWDM, VXLAN & EVPN-BGP (D3.js)'
                    : topologySubView === 'global_fiber_audit'
                    ? 'Global Fiber Connectivity Audit — Subsea & Terrestrial Routes'
                    : topologySubView === 'bgp_ecmp_isis'
                    ? 'BGP (eBGP / EVPN), ECMP Multipath & IS-IS Underlay Peering'
                    : 'VXLAN & GENEVE Multi-Tenancy Overlay Reference Topologies'}
                </h1>
                <p className="text-xs text-slate-400 mt-0.5">
                  {topologySubView === 'threat_heatmap'
                    ? 'Real-time incident density overlaid on sovereign European, APAC, LATAM, Caribbean (GCF/SCF) & NAP of the Americas backbone links with regional zoom.'
                    : topologySubView === 'microsegmentation'
                    ? 'Zero-trust East-West microsegmentation across Enterprise IT Campus, Sovereign Spine-Leaf / Kubernetes Datacenters, Industrial DMZ (L3.5), and Purdue L0–L3 OT/ICS cells'
                    : topologySubView === 'dark_fiber_resiliency'
                    ? 'D3.js physical-layer topology illustrating redundant North/South Dark Fiber conduits between data centers with VXLAN/EVPN-BGP traffic separation and sub-50ms failover.'
                    : topologySubView === 'global_fiber_audit'
                    ? 'Latency, physical diversity, and consortium/private ownership audit across EllaLink, Amitié, MAREA, Dunant, Grace Hopper, 2Africa, UAE–India Subsea + Satcom, SEA-ME-WE 6, JUPITER, and European Dark Fiber.'
                    : topologySubView === 'bgp_ecmp_isis'
                    ? 'Live eBGP IXP/DCI & iBGP EVPN sessions with RPKI/BFD, 4-way/8-way ECMP hash load balancing, and IS-IS Level-2 SRv6 / TI-LFA sub-50ms underlay convergence.'
                    : 'Interactive reader guide and 4 complexity-tiered sample network topology maps comparing VXLAN (RFC 7348) and GENEVE (RFC 8926) multi-tenant overlays, packet encapsulation, and PQC underlay hardening.'}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 self-start shrink-0">
                <button
                  type="button"
                  onClick={() => void handleExportCombinedTopologyVectorPdf()}
                  disabled={isExportingTopologyPdf}
                  className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold text-xs inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer disabled:opacity-60"
                >
                  {isExportingTopologyPdf ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <FileDown className="w-3.5 h-3.5" />
                  )}
                  <span>
                    {isExportingTopologyPdf
                      ? 'Generating Vector PDF...'
                      : 'Export Executive Vector PDF'}
                  </span>
                </button>
              </div>
            </div>

            {topologyPdfNotice && (
              <div className="px-4 py-2.5 rounded-lg bg-slate-900 border border-cyan-800/80 text-xs font-mono text-cyan-300 flex items-center justify-between gap-2">
                <span>{topologyPdfNotice}</span>
                <button
                  type="button"
                  onClick={() => setTopologyPdfNotice(null)}
                  className="text-slate-500 hover:text-slate-200 cursor-pointer"
                >
                  Dismiss
                </button>
              </div>
            )}

            <div className="inline-flex flex-wrap p-1 bg-slate-900 border border-slate-800 rounded-lg font-mono text-xs shrink-0 self-start gap-1">
                <button
                  type="button"
                  onClick={() => setTopologySubView('threat_heatmap')}
                  className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    topologySubView === 'threat_heatmap'
                      ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Threat Density Heatmap
                </button>
                <button
                  type="button"
                  onClick={() => setTopologySubView('microsegmentation')}
                  className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    topologySubView === 'microsegmentation'
                      ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  4-Domain Microsegmentation
                </button>
                <button
                  type="button"
                  onClick={() => setTopologySubView('vxlan_geneve')}
                  className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    topologySubView === 'vxlan_geneve'
                      ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  VXLAN / GENEVE [RFC 7348·8926]
                </button>
                <button
                  type="button"
                  onClick={() => setTopologySubView('dark_fiber_resiliency')}
                  className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    topologySubView === 'dark_fiber_resiliency'
                      ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Dark Fiber Resiliency (D3)
                </button>
                <button
                  type="button"
                  onClick={() => setTopologySubView('global_fiber_audit')}
                  className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    topologySubView === 'global_fiber_audit'
                      ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Global Fiber Connectivity Audit
                </button>
                <button
                  type="button"
                  onClick={() => setTopologySubView('bgp_ecmp_isis')}
                  className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    topologySubView === 'bgp_ecmp_isis'
                      ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  BGP / ECMP / IS-IS Peering
                </button>
            </div>

            <TopologyRpkiBgpOverlayD3
              activeRpkiRejections={rpkiRouteMapRejections}
              getPrimaryTopologySvg={getPrimaryTopologySvg}
              activeTopologyLabel={activeTopologyTitle}
              firewallFleetCount={firewalls.length}
              onAutoBlockGeoAsn={(req) => {
                setRpkiRouteMapRejections((prev) => [
                  req,
                  ...prev.filter((r) => r.alertId !== req.alertId),
                ]);
                const targetFw =
                  firewalls.find((f) => f.id === req.targetFirewallId) || firewalls[0];
                if (targetFw) {
                  const tableName =
                    targetFw.activeDynamicTables[0]?.tableName || '<bruteforce>';
                  handleInjectIpToTable(targetFw.id, tableName, req.prefix);
                }
                appendComplianceAuditEntry({
                  actionType: 'FIREWALL_RULE_CHANGE',
                  actorType: 'AI_AGENT',
                  actorId: 'GEO-ASN-EE-SEA-AUTO-01',
                  actorName: 'Automated Regional ASN Geofencing Engine',
                  targetAsset: `${req.prefix} (AS${req.originAsn})`,
                  summary: `Automatically blocked high-risk EE/SEA ASN prefix ${req.prefix} via BGP RTBH & dynamic firewall table.`,
                  complianceRef: 'RFC 7999 / GEO-ASN-EE-SEA-AUTO-01',
                });
              }}
              onInitiateRpkiRouteMapRejection={(req) => {
                setRpkiRouteMapRejections((prev) => [
                  req,
                  ...prev.filter((r) => r.alertId !== req.alertId),
                ]);
                const targetFw =
                  firewalls.find((f) => f.id === req.targetFirewallId) || firewalls[0];
                if (targetFw) {
                  const tableName =
                    targetFw.activeDynamicTables[0]?.tableName || '<bruteforce>';
                  handleInjectIpToTable(targetFw.id, tableName, req.prefix);
                  setSelectedFwId(targetFw.id);
                }
                handleSetActiveTab('firewalls');
              }}
            />

            <div ref={topologyCanvasRef}>
              {topologySubView === 'threat_heatmap' ? (
                <ThreatDensityHeatmap
                  telemetryEvents={telemetryEvents}
                  firewalls={firewalls}
                  edrSensors={edrSensors}
                  onQuarantineIp={(ip) =>
                    handleInjectIpToTable('fw-openbsd-01', '<bruteforce>', ip)
                  }
                  onInspectFirewalls={() => handleSetActiveTab('firewalls')}
                  onInspectEdr={() => handleSetActiveTab('edr')}
                  onSimulateEuropeSurge={handleSimulateEuropeSurge}
                />
              ) : topologySubView === 'microsegmentation' ? (
                <MultiTenantTopologyGraph
                  telemetryEvents={telemetryEvents}
                  latestAnalysis={latestAnalysis}
                  edrSensors={edrSensors}
                />
              ) : topologySubView === 'dark_fiber_resiliency' ? (
                <DarkFiberResiliencyTopology />
              ) : topologySubView === 'global_fiber_audit' ? (
                <GlobalFiberConnectivityAudit />
              ) : topologySubView === 'bgp_ecmp_isis' ? (
                <BgpEcmpIsisPeeringPanel />
              ) : (
                <VxlanGeneveMultiTenancyGuide />
              )}
            </div>
          </div>
        )}

        {activeTab === 'routing_protocols' && (
          <RoutingProtocolsEcmpHub
            firewalls={firewalls}
            onNavigateTab={handleSetActiveTab}
          />
        )}

        {activeTab === 'architecture' && (
          <SystemArchitectureView
            firewalls={firewalls}
            edrSensors={edrSensors}
            onNavigateToZtna={() => handleSetActiveTab('ztna')}
            onNavigateToFirewalls={() => handleSetActiveTab('firewalls')}
          />
        )}

        {activeTab === 'discovery' && (
          <NetworkDiscoveryTool
            lifecycleAssets={lifecycleAssets}
            onAddAssetToLifecycle={handleAddAssetToLifecycle}
          />
        )}

        {activeTab === 'banking_ops' && (
          <CentralBankOpsCommandView
            firewalls={firewalls}
            telemetryEvents={telemetryEvents}
            globalDenyList={globalDenyList}
            onAddToGlobalDenyList={handleAddToGlobalDenyList}
            onRemoveFromGlobalDenyList={handleRemoveFromGlobalDenyList}
            onSyncAllPerimeterFirewalls={handleSyncAllPerimeterFirewalls}
            onAppendAuditEntry={appendComplianceAuditEntry}
            onDispatchTelemetryAlert={(event) =>
              setTelemetryEvents((prev) => [event, ...prev.slice(0, 150)])
            }
          />
        )}

        {activeTab === 'grc_eu_nasscom' && (
          <EuNasscomGrcGovernanceHub
            onlineFirewalls={firewalls.filter((f) => f.status !== 'degraded').length}
            totalFirewalls={firewalls.length}
            onNavigateTab={handleSetActiveTab}
          />
        )}

        {activeTab === 'dora_compliance' && (
          <DoraComplianceDashboard
            firewalls={firewalls}
            edrSensors={edrSensors}
            telemetryEvents={telemetryEvents}
            playbooks={playbooks}
            auditLogEntries={complianceAuditLog}
            onNavigateToGateway={() => handleSetActiveTab('file_gateway')}
            onNavigateToHealthLocker={() => handleSetActiveTab('health')}
            onOpenComplianceArtifacts={() => setIsComplianceArtifactsOpen(true)}
          />
        )}

        {activeTab === 'nis2_recyf' && (
          <Nis2RecyfGovernanceHub
            firewalls={firewalls}
            edrSensors={edrSensors}
            telemetryEvents={telemetryEvents}
            playbooks={playbooks}
            onNavigateTab={handleSetActiveTab}
          />
        )}

        {activeTab === 'security_policy_ops' && (
          <SecurityPolicyOperationsHub onNavigateTab={handleSetActiveTab} />
        )}

        {activeTab === 'cyber_insurance' && (
          <CyberInsuranceAssuranceHub
            firewalls={firewalls}
            edrSensors={edrSensors}
            onNavigateTab={handleSetActiveTab}
          />
        )}

        {activeTab === 'anssi_backup' && (
          <AnssiBackupRestorePanel
            firewalls={firewalls}
            edrSensors={edrSensors}
            onNavigateTab={handleSetActiveTab}
          />
        )}

        {activeTab === 'full_circle_epc' && (
          <FullCircleEpcHub
            firewalls={firewalls}
            edrSensors={edrSensors}
            lifecycleAssets={lifecycleAssets}
            onNavigateTab={handleSetActiveTab}
          />
        )}

        {activeTab === 'siem_hub' && (
          <SiemIntegrationHub
            telemetryEvents={telemetryEvents}
            firewalls={firewalls}
            edrSensors={edrSensors}
            onNavigateTab={handleSetActiveTab}
          />
        )}

        {activeTab === 'telecom_carrier' && (
          <TelecomCarrierSecurityHub
            firewalls={firewalls}
            edrSensors={edrSensors}
            telemetryEvents={telemetryEvents}
            onNavigateTab={handleSetActiveTab}
          />
        )}

        {activeTab === 'legal_vault' && (
          <LegalEvidenceVault
            latestAnalysis={latestAnalysis}
            telemetryEvents={telemetryEvents}
            playbooks={playbooks}
            agents={aiAgents}
            firewalls={firewalls}
            edrSensors={edrSensors}
            isAutonomousMode={isAutonomousMode}
          />
        )}

        {activeTab === 'uspto_ip_office' && (
          <UsptoIpOfficeCommandView
            onLogComplianceAudit={appendComplianceAuditEntry}
          />
        )}

        {activeTab === 'chain_of_custody' && (
          <ForensicChainOfCustodyDashboard
            latestAnalysis={latestAnalysis}
            telemetryEvents={telemetryEvents}
            playbooks={playbooks}
            firewalls={firewalls}
            edrSensors={edrSensors}
            auditLogEntries={complianceAuditLog}
          />
        )}

        {activeTab === 'six_sigma_qc' && (
          <SixSigmaQualityControlDashboard
            firewalls={firewalls}
            edrSensors={edrSensors}
            playbooks={playbooks}
            telemetryEvents={telemetryEvents}
          />
        )}

        {activeTab === 'crisis_sectors' && <CriticalSectorCrisisHub />}

        {activeTab === 'health' && (
          <SystemHealthDashboard
            firewalls={firewalls}
            edrSensors={edrSensors}
            telemetryEvents={telemetryEvents}
            onTriggerPingTest={handleTriggerPingTest}
            isPinging={isPinging}
            onNavigateToGreenDc={() => handleSetActiveTab('green_dc')}
            activeRpkiRejections={rpkiRouteMapRejections}
            onInitiateRpkiRouteMapRejection={(req) => {
              setRpkiRouteMapRejections((prev) => [
                req,
                ...prev.filter((r) => r.alertId !== req.alertId),
              ]);
              const targetFw =
                firewalls.find((f) => f.id === req.targetFirewallId) || firewalls[0];
              if (targetFw) {
                const tableName =
                  targetFw.activeDynamicTables[0]?.tableName || '<bruteforce>';
                handleInjectIpToTable(targetFw.id, tableName, req.prefix);
                setSelectedFwId(targetFw.id);
              }
              handleSetActiveTab('firewalls');
            }}
          />
        )}

        {activeTab === 'green_dc' && <GreenDataCenterDashboard />}

        {activeTab === 'knowledge' && (
          <KnowledgeHubView onNavigateTab={handleSetActiveTab} />
        )}

        {activeTab === 'billing' && (
          <EnterpriseBillingAndInvestors
            onSimulateEuropeSurge={handleSimulateEuropeSurge}
            onNavigateToHeatmap={() => {
              setTopologySubView('threat_heatmap');
              handleSetActiveTab('topology');
            }}
            onOpenComplianceArtifacts={() => setIsComplianceArtifactsOpen(true)}
            firewalls={firewalls}
            edrSensors={edrSensors}
            lifecycleAssets={lifecycleAssets}
          />
        )}

        {activeTab === 'telemetry_matrix' && (
          <div className="space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div>
                <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
                  {matrixSubView === 'flow_matrix'
                    ? 'Security Solutions Flow & Feature-Set Matrix'
                    : 'Telemetry Surface Health Matrix'}
                </h1>
                <p className="text-xs text-slate-400 mt-0.5">
                  {matrixSubView === 'flow_matrix'
                    ? 'End-to-end security architecture flow matrix comparing commercial & open-source firewalls, ZTNA, EDR/XDR, NDR, SIEM/SOAR, HSM/PAM, and QKD solutions by ports, crypto, and capabilities.'
                    : 'Real-time color-coded incident frequency & anomaly delta grid mapped by origin platform and severity level'}
                </p>
              </div>
              <div className="inline-flex p-1 bg-slate-900 border border-slate-800 rounded-lg font-mono text-xs shrink-0 self-start gap-1">
                <button
                  type="button"
                  onClick={() => setMatrixSubView('flow_matrix')}
                  className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    matrixSubView === 'flow_matrix'
                      ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Security Solutions Flow Matrix
                </button>
                <button
                  type="button"
                  onClick={() => setMatrixSubView('telemetry_surface')}
                  className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    matrixSubView === 'telemetry_surface'
                      ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Telemetry Surface Health Matrix
                </button>
              </div>
            </div>
            {matrixSubView === 'flow_matrix' ? (
              <SecuritySolutionsFlowMatrix firewalls={firewalls} />
            ) : (
              <TelemetrySurfaceMatrix
                telemetryEvents={telemetryEvents}
                onQuarantineIp={(ip) => {
                  handleInjectIpToTable('fw-openbsd-01', '<bruteforce>', ip);
                }}
              />
            )}
          </div>
        )}

        {activeTab === 'file_gateway' && (
          <div className="space-y-4">
            <OtItPqcFileGateway
              onBlockScadaSourceIp={(entry) => {
                handleAddToGlobalDenyList({
                  indicator: entry.ip,
                  type: 'IPv4',
                  severity: entry.severity,
                  reason: entry.reason,
                });
                const now = new Date();
                const ts =
                  now.toTimeString().split(' ')[0] +
                  '.' +
                  String(now.getMilliseconds()).padStart(3, '0');
                setTelemetryEvents((prev) => [
                  {
                    id: `evt-nozomi-${Date.now()}`,
                    timestamp: ts,
                    device: 'nozomi-grd-substation-01',
                    platform: 'Linux',
                    severity: entry.severity,
                    srcIp: entry.ip,
                    srcPort: 502,
                    dstIp: '10.240.12.14',
                    dstPort: 502,
                    proto: 'TCP',
                    action: 'BLOCK',
                    message: `Nozomi Guardian + Optical Diode: Blocked ${entry.protocol} (${entry.functionCode}) from ${entry.ip}`,
                    mitreTactic: 'Impair Process Control',
                    mitreTechnique: 'T0855 - Unauthorized Command Message',
                    anomalyDelta: 5.1,
                  },
                  ...prev.slice(0, 150),
                ]);
              }}
            />
          </div>
        )}

        {activeTab === 'pqc_readiness' && (
          <div className="space-y-4">
            <PqcReadinessScorecard />
          </div>
        )}

        {activeTab === 'vpn_pqc' && (
          <div className="space-y-4">
            <OpenSourceVpnPqcConsole />
          </div>
        )}

        {activeTab === 'pqc_tunnel_monitor' && (
          <div className="space-y-4">
            <PqcTunnelMonitorTab />
          </div>
        )}

        {activeTab === 'ztna' && (
          <div className="space-y-4">
            <ZtnaManagementConsole 
              firewalls={firewalls}
              edrSensors={edrSensors}
              onOpenComplianceArtifacts={() => setIsComplianceArtifactsOpen(true)}
            />
          </div>
        )}

        {activeTab === 'zero_trust_agents' && (
          <div className="space-y-4">
            <ZeroTrustAgentsHub
              firewalls={firewalls}
              edrSensors={edrSensors}
            />
          </div>
        )}

        {activeTab === 'pam_microseg_hub' && (
          <EnterprisePamMicrosegHubView onNavigateTab={handleSetActiveTab} />
        )}

        {activeTab === 'rbac_abac' && <RbacAbacGovernanceView />}

        {activeTab === 'firewalls' && (
          <FirewallFleetView
            firewalls={firewalls}
            selectedFwId={selectedFwId}
            onSelectFw={setSelectedFwId}
            onInjectIpToTable={handleInjectIpToTable}
            onRemoveIpFromTable={handleRemoveIpFromTable}
            onOpenRuleSynthesizer={() => setIsRuleConverterOpen(true)}
            edrSensors={edrSensors}
            rpkiRouteMapRejections={rpkiRouteMapRejections}
            onRemoveRpkiRouteMapRejection={(alertId) => {
              setRpkiRouteMapRejections((prev) => prev.filter((r) => r.alertId !== alertId));
            }}
            globalDenyList={globalDenyList}
            onQuarantineToGlobalDenyList={handleAddToGlobalDenyList}
            onRemoveFromGlobalDenyList={handleRemoveFromGlobalDenyList}
            onDispatchSocVolumetricAlert={handleDispatchSocVolumetricAlert}
          />
        )}

        {activeTab === 'multi_os_lab' && (
          <MultiOsKernelLabView onNavigateTab={handleSetActiveTab} />
        )}

        {activeTab === 'sandbox' && (
          <VirtualSandboxModule
            onDeployRuleToProduction={handleDeployRuleToProduction}
            isDeploying={isDeploying}
          />
        )}

        {activeTab === 'red_team' && (
          <RedTeamOperationsCenter
            firewalls={firewalls}
            edrSensors={edrSensors}
            onInjectScenario={handleInjectScenario}
            onNavigateTab={handleSetActiveTab}
          />
        )}

        {activeTab === 'zero_day_intel' && (
          <ProactiveZeroDayIntelligence
            firewalls={firewalls}
            edrSensors={edrSensors}
            lifecycleAssets={lifecycleAssets}
            onNavigateToLifecycle={() => handleSetActiveTab('lifecycle')}
            onNavigateToSoar={() => handleSetActiveTab('soar')}
          />
        )}

        {activeTab === 'lifecycle' && (
          <div className="space-y-6">
            <HardwareInventoryLifecycleTracker
              lifecycleAssets={lifecycleAssets}
              firewalls={firewalls}
              edrSensors={edrSensors}
            />
            <AssetLifecycleDashboard
              assets={lifecycleAssets}
              setAssets={setLifecycleAssets}
              edrSensors={edrSensors}
              onNavigateToDiscovery={() => handleSetActiveTab('discovery')}
              onQuarantineAsset={handleQuarantineFirmwareAsset}
              onInspectSoarPlaybook={(playbookId) => {
                setActivePlaybookId(playbookId);
                handleSetActiveTab('soar');
              }}
            />
          </div>
        )}

        {activeTab === 'hardware_audit' && (
          <div className="space-y-6">
            <HardwareInventoryLifecycleTracker
              lifecycleAssets={lifecycleAssets}
              firewalls={firewalls}
              edrSensors={edrSensors}
            />
            <PhysicalHardwareAuditView
              firewalls={firewalls}
              lifecycleAssets={lifecycleAssets}
              onNavigateTab={handleSetActiveTab}
            />
          </div>
        )}

        {activeTab === 'oss_sbom' && (
          <PermissiveOssSbomCatalogView
            lifecycleAssets={lifecycleAssets}
            firewalls={firewalls}
            edrSensors={edrSensors}
            onNavigateTab={handleSetActiveTab}
          />
        )}

        {activeTab === 'edr' && (
          <EdrXdrTelemetryView
            sensors={edrSensors}
            selectedSensorId={selectedSensorId}
            onSelectSensor={setSelectedSensorId}
            onQuarantineHost={handleQuarantineHost}
            onReleaseHost={handleReleaseHost}
            onKillProcess={handleKillProcess}
            onSuspendProcess={handleSuspendProcess}
            onBlockHashFleetWide={handleBlockHashFleetWide}
            onCaptureMemoryDump={handleCaptureMemoryDump}
            onRemediateFim={handleRemediateFim}
            onTogglePolicy={handleToggleEdrPolicy}
          />
        )}

        {activeTab === 'predictive' && (
          <PredictiveBehavioralView
            latestAnalysis={latestAnalysis}
            telemetryEvents={telemetryEvents}
            onTriggerReanalysis={handleTriggerThreatSweep}
            isAnalyzing={isAnalyzing}
            onNavigateTab={handleSetActiveTab}
          />
        )}

        {activeTab === 'training' && (
          <UnsupervisedModelTrainer
            trainingState={unsupervisedState}
            onTrainModel={handleTrainModel}
            telemetryEvents={telemetryEvents}
            onTriggerSoarPlaybook={(scenario) => {
              handleInjectScenario(scenario);
              handleSetActiveTab('soar');
            }}
          />
        )}

        {activeTab === 'soar' && (
          <AiAgentSoarCenter
            agents={aiAgents}
            playbooks={playbooks}
            activePlaybookId={activePlaybookId}
            onSelectPlaybook={setActivePlaybookId}
            onExecutePlaybookStep={handleExecutePlaybookStep}
            onExecuteFullPlaybook={handleExecuteSoarRemediation}
            onRollbackStep={handleRollbackStep}
            onGenerateCustomPlaybook={handleGenerateCustomPlaybook}
            onDeployArchitectedPlaybook={(newPlaybook) => {
              setPlaybooks((prev) => [newPlaybook, ...prev]);
              setActivePlaybookId(newPlaybook.playbookId);
              appendComplianceAuditEntry({
                actionType: 'PLAYBOOK_EXECUTION',
                ...activeSocActor,
                targetAsset: `${newPlaybook.playbookId} (${newPlaybook.title})`,
                summary: `Deployed custom visual SOAR workflow (${newPlaybook.steps.length} chained ARTEX control steps) into active repository.`,
                complianceRef: 'ARTEX-WF · SecNumCloud 3.2',
                outcome: 'VERIFIED',
              });
            }}
            isExecutingPlaybook={isSoarExecuting}
            isAutonomousMode={isAutonomousMode}
            onToggleAutonomousMode={handleToggleAutonomousMode}
            latestAnalysis={latestAnalysis}
            telemetryEvents={telemetryEvents}
            firewalls={firewalls}
            edrSensors={edrSensors}
            onQuarantineIp={(ip) => handleInjectIpToTable('fw-openbsd-01', '<bruteforce>', ip)}
            onBlockPerimeterFirewall={(entry) => {
              handleAddToGlobalDenyList({
                indicator: entry.indicator,
                type: 'IPv4',
                severity: entry.severity,
                reason: entry.reason,
              });
              const now = new Date();
              const ts =
                now.toTimeString().split(' ')[0] +
                '.' +
                String(now.getMilliseconds()).padStart(3, '0');
              setTelemetryEvents((prev) => [
                {
                  id: `evt-darktrace-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
                  timestamp: ts,
                  device: 'obsd-gw-edge-alpha',
                  platform: 'OpenBSD',
                  severity: entry.severity,
                  srcIp: entry.indicator,
                  srcPort: 443,
                  dstIp: '198.51.100.1',
                  dstPort: 443,
                  proto: 'TLS',
                  action: 'BLOCK',
                  message: `${entry.sourceSystem}: Auto-triggered perimeter firewall block for ${entry.indicator} (${entry.reason})`,
                  mitreTactic: 'Command and Control',
                  mitreTechnique: 'T1071.001 - Darktrace RESPOND Autonomous Block',
                  anomalyDelta: 5.3,
                },
                ...prev.slice(0, 150),
              ]);
            }}
            seedHuntEvent={seedHuntEvent}
            onClearSeedHuntEvent={() => setSeedHuntEvent(null)}
            onEmitHuntTelemetryEvent={(huntEvent) => {
              setTelemetryEvents((prev) => [huntEvent, ...prev.slice(0, 150)]);
              setAiAgents((prev) =>
                prev.map((a) =>
                  a.role === 'Deep Threat Hunter'
                    ? {
                        ...a,
                        eventsProcessed: a.eventsProcessed + 1,
                        lastAction: huntEvent.message,
                      }
                    : a
                )
              );
            }}
          />
        )}
          </Suspense>
        </main>
        <TrademarkPatentFooterBar
          compact
          onOpenUsptoIpCenter={() => handleSetActiveTab('uspto_ip_office')}
        />
      </TopNav>

      {/* Real-time Streaming Packet & Log Drawer */}
      <LiveTelemetryStreamDrawer
        events={telemetryEvents}
        isStreaming={isStreaming}
        onToggleStreaming={() => setIsStreaming(!isStreaming)}
        onClearEvents={() => setTelemetryEvents([])}
        speed={streamSpeed}
        onChangeSpeed={setStreamSpeed}
        onCreateHuntRuleFromEvent={(evt) => {
          setSeedHuntEvent(evt);
          handleSetActiveTab('soar');
        }}
      />

      {/* On-demand Modals & Drawers (loaded only when opened) */}
      <Suspense fallback={null}>
        {isRuleConverterOpen && (
          <RuleConverterModal
            isOpen={isRuleConverterOpen}
            onClose={() => setIsRuleConverterOpen(false)}
            onConvertRule={handleConvertRule}
          />
        )}

        {isExportReportOpen && (
          <ExportComplianceReportModal
            isOpen={isExportReportOpen}
            onClose={() => setIsExportReportOpen(false)}
            latestAnalysis={latestAnalysis}
            telemetryEvents={telemetryEvents}
            firewalls={firewalls}
            edrSensors={edrSensors}
          />
        )}

        {isComplianceArtifactsOpen && (
          <ComplianceArtifactsDrawer
            isOpen={isComplianceArtifactsOpen}
            onClose={() => setIsComplianceArtifactsOpen(false)}
            lifecycleAssets={lifecycleAssets}
            telemetryEvents={telemetryEvents}
            latestAnalysis={latestAnalysis}
            auditLogEntries={complianceAuditLog}
          />
        )}
      </Suspense>
    </>
  );
}

export default function App() {
  return (
    <FirestoreErrorBoundary>
      <ThemeProvider>
        <FirebaseProvider>
          <AccessControlProvider>
            <I18nProvider>
              <AppContent />
            </I18nProvider>
          </AccessControlProvider>
        </FirebaseProvider>
      </ThemeProvider>
    </FirestoreErrorBoundary>
  );
}
