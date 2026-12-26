import React, { useState, useMemo, useEffect, useCallback } from 'react';
import { 
  HeartPulse, 
  Server, 
  Cpu, 
  Clock, 
  Wifi, 
  ShieldCheck, 
  ShieldAlert, 
  RefreshCw, 
  Search, 
  Activity,
  Layers,
  ArrowUpDown,
  CheckCircle2,
  AlertTriangle,
  Ban,
  TrendingUp,
  TrendingDown,
  Zap,
  BarChart3,
  ExternalLink,
  X,
  Info,
  Gauge,
  Leaf,
  Download,
  FileCheck,
  FileText,
  ArrowRight
} from 'lucide-react';
import { 
  ResponsiveContainer, 
  AreaChart, 
  Area, 
  LineChart, 
  Line, 
  Tooltip, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  ReferenceLine 
} from 'recharts';
import { FirewallNode, EdrSensor, TelemetryEvent } from '../types/security';
import { SUSTAINABLE_DATACENTER_METRICS } from '../data/complianceAndSustainabilityData';
import { CYBERSECURITY_KPI_CATALOG, CybersecurityKpiMetric } from '../data/knowledgeAndEnterpriseData';
import { useI18n } from '../i18n/translations';
import { ComplianceAuditTrail } from './ComplianceAuditTrail';
import { NistNis2FrameworkTracker } from './NistNis2FrameworkTracker';
import { DoraRiskImpactMatrix } from './DoraRiskImpactMatrix';
import { DoraComplianceEvidenceLocker } from './DoraComplianceEvidenceLocker';
import { GpuUtilizationMonitorWidget } from './GpuUtilizationMonitorWidget';
import { OpenStackControllerHealthMonitor } from './OpenStackControllerHealthMonitor';
import { OpenShiftKubernetesClusterHealthMonitor } from './OpenShiftKubernetesClusterHealthMonitor';
import { OpenStackHighAvailabilityAlerting } from './OpenStackHighAvailabilityAlerting';
import { OpenStackClusterCapacityHeatmap } from './OpenStackClusterCapacityHeatmap';
import { NeutronVirtualNetworkTopologyCard } from './NeutronVirtualNetworkTopologyCard';
import { CephStorageClusterHealthPanel } from './CephStorageClusterHealthPanel';
import { EncryptionStandardsCoverageHeatmap } from './EncryptionStandardsCoverageHeatmap';
import { ZeroTrustCryptoPostureMatrix } from './ZeroTrustCryptoPostureMatrix';
import { EbpfPolicyAuditorPanel } from './EbpfPolicyAuditorPanel';
import { RegulatoryComplianceHeatmapWidget } from './RegulatoryComplianceHeatmapWidget';
import { RoutingProtocolHealthPanel } from './RoutingProtocolHealthPanel';
import { RpkiBgpSecurityMonitorPanel } from './RpkiBgpSecurityMonitorPanel';
import { PredictiveDivergenceGaugeD3 } from './PredictiveDivergenceGaugeD3';
import { ForensicDatabaseHealthPanel } from './ForensicDatabaseHealthPanel';
import { RegionalRpkiTrustMatrixD3 } from './RegionalRpkiTrustMatrixD3';
import { ThalesLunaHsmMatrixD3 } from './ThalesLunaHsmMatrixD3';
import { HsmClusterCommandPanel } from './HsmClusterCommandPanel';
import { ArtexSecurityFrameworkPanelD3 } from './ArtexSecurityFrameworkPanelD3';
import { ArtexGapAnalysisOverlayD3 } from './ArtexGapAnalysisOverlayD3';
import { ArtexOperationalTopologyMapD3 } from './ArtexOperationalTopologyMapD3';
import { ArtexControlId } from '../utils/artexDefenseFramework';
import { generateArtexOperationalHandbookPdf } from '../utils/artexOperationalHandbookPdf';
import { INITIAL_ARCHITECTURE_SNAPSHOTS } from './SystemArchitectureVersionHistoryPanel';
import {
  INITIAL_RPKI_INVALID_ANNOUNCEMENTS,
  RpkiInvalidAnnouncement,
  RpkiRouteMapRejectionRequest,
  RpkiHijackAlertBell,
  RpkiHijackPopupToast,
  RpkiHijackAlertDrawer,
  buildRpkiRouteMapRejectionRequest,
} from './RpkiHijackAlertCenter';

export interface PacketHealthPoint {
  hour: string;
  hourLabel: string;
  health: number; // 0 - 100% composite health
  ppsRate: number; // Packets per second
  dropPct: number; // Dropped / blocked percentage
  latencyMs: number;
}

export interface FirewallKpiKriData {
  avgHealth24h: number;
  healthDelta: number;
  peakPps: number;
  avgPps: number;
  peakDropPct: number;
  avgDropPct: number;
  stateTableUtilizationPct: number;
  kpiStatus: 'OPTIMAL' | 'ACCEPTABLE' | 'DEGRADED';
  kriRiskLevel: 'LOW' | 'ELEVATED' | 'HIGH';
  kriAlertReason?: string;
  history: PacketHealthPoint[];
}

// Generate realistic deterministic 24-hour packet processing trends for each firewall node
export function generateFirewall24hHealthHistory(firewall: FirewallNode): FirewallKpiKriData {
  const history: PacketHealthPoint[] = [];
  const hours = [
    '00h', '01h', '02h', '03h', '04h', '05h', '06h', '07h', 
    '08h', '09h', '10h', '11h', '12h', '13h', '14h', '15h', 
    '16h', '17h', '18h', '19h', '20h', '21h', '22h', 'Now'
  ];

  // Base parameters per firewall architecture
  let baseHealth = 99.4;
  let basePps = 36000;
  let baseDrop = 1.4;
  let baseLatency = firewall.latencyMs || 0.45;
  let peakDropHour = 14;
  let elevatedKri = false;
  let kriReason = undefined;

  if (firewall.type === 'linux_nftables') {
    baseHealth = 99.85;
    basePps = 58000;
    baseDrop = 0.6;
    baseLatency = 0.08;
    peakDropHour = 16;
  } else if (firewall.type === 'palo_alto') {
    baseHealth = 97.4;
    basePps = 44000;
    baseDrop = 4.2;
    baseLatency = 1.65;
    peakDropHour = 18;
    elevatedKri = true;
    kriReason = 'App-ID inspection queue latency spike during encrypted burst (Peak Drop 12.8%)';
  } else if (firewall.type === 'freebsd_ipfw') {
    baseHealth = 98.9;
    basePps = 29000;
    baseDrop = 1.8;
    baseLatency = 0.52;
    peakDropHour = 11;
  } else if (firewall.type === 'fortinet') {
    baseHealth = 98.7;
    basePps = 16000;
    baseDrop = 2.1;
    baseLatency = 0.82;
    peakDropHour = 9;
  } else if (firewall.type === 'cisco_firepower') {
    baseHealth = 98.2;
    basePps = 24000;
    baseDrop = 3.1;
    baseLatency = 1.12;
    peakDropHour = 20;
  }

  let totalHealth = 0;
  let totalPps = 0;
  let totalDrop = 0;
  let peakPps = 0;
  let peakDrop = 0;

  hours.forEach((h, idx) => {
    // Generate deterministic time-series variation with realistic diurnal traffic curve
    const diurnalFactor = Math.sin((idx / 24) * Math.PI) * 0.45 + 0.8;
    const isPeakHour = idx === peakDropHour;

    let drop = baseDrop * (0.8 + (idx % 5) * 0.1);
    let health = baseHealth - ((drop - baseDrop) * 0.35);
    let pps = Math.round(basePps * diurnalFactor + (idx * 280));
    let latency = baseLatency + (isPeakHour ? 0.35 : (idx % 3) * 0.02);

    if (isPeakHour) {
      if (firewall.type === 'palo_alto') {
        drop = 12.8;
        health = 94.2;
        pps = Math.round(basePps * 1.55);
      } else if (firewall.type === 'openbsd_pf') {
        drop = 6.4;
        health = 98.2;
        pps = Math.round(basePps * 1.35);
      } else {
        drop = baseDrop * 2.8;
        health = baseHealth - 1.2;
        pps = Math.round(basePps * 1.25);
      }
    }

    // Bound values
    health = Math.min(100, Math.max(88, Number(health.toFixed(2))));
    drop = Math.min(100, Math.max(0.1, Number(drop.toFixed(2))));
    latency = Number(latency.toFixed(2));

    totalHealth += health;
    totalPps += pps;
    totalDrop += drop;
    if (pps > peakPps) peakPps = pps;
    if (drop > peakDrop) peakDrop = drop;

    history.push({
      hour: h,
      hourLabel: `T-${24 - idx}h (${h})`,
      health,
      ppsRate: pps,
      dropPct: drop,
      latencyMs: latency
    });
  });

  const avgHealth24h = Number((totalHealth / 24).toFixed(2));
  const avgPps = Math.round(totalPps / 24);
  const avgDropPct = Number((totalDrop / 24).toFixed(2));
  const healthDelta = Number((history[23].health - history[0].health).toFixed(2));
  const stateTableUtilizationPct = Math.min(100, Math.round(((firewall.activeRulesCount * 45) / 65536) * 100));

  let kpiStatus: 'OPTIMAL' | 'ACCEPTABLE' | 'DEGRADED' = 'OPTIMAL';
  if (avgHealth24h < 96.0) kpiStatus = 'DEGRADED';
  else if (avgHealth24h < 98.5) kpiStatus = 'ACCEPTABLE';

  let kriRiskLevel: 'LOW' | 'ELEVATED' | 'HIGH' = 'LOW';
  if (peakDrop > 10.0 || elevatedKri) kriRiskLevel = 'ELEVATED';
  if (peakDrop > 25.0) kriRiskLevel = 'HIGH';

  return {
    avgHealth24h,
    healthDelta,
    peakPps,
    avgPps,
    peakDropPct: Number(peakDrop.toFixed(2)),
    avgDropPct,
    stateTableUtilizationPct,
    kpiStatus,
    kriRiskLevel,
    kriAlertReason: kriReason,
    history
  };
}

interface SystemHealthDashboardProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents?: TelemetryEvent[];
  onTriggerPingTest: (deviceId: string) => void;
  isPinging: boolean;
  onNavigateToGreenDc?: () => void;
  activeRpkiRejections?: RpkiRouteMapRejectionRequest[];
  onInitiateRpkiRouteMapRejection?: (req: RpkiRouteMapRejectionRequest) => void;
}

export const SystemHealthDashboard: React.FC<SystemHealthDashboardProps> = ({
  firewalls,
  edrSensors,
  telemetryEvents = [],
  onTriggerPingTest,
  isPinging,
  onNavigateToGreenDc,
  activeRpkiRejections = [],
  onInitiateRpkiRouteMapRejection,
}) => {
  const { t } = useI18n();
  const [filterCategory, setFilterCategory] = useState<'all' | 'firewalls' | 'edr'>('all');
  const [filterHealth, setFilterHealth] = useState<'all' | 'nominal' | 'warning' | 'quarantined'>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [kpiPillarFilter, setKpiPillarFilter] = useState<'All' | CybersecurityKpiMetric['pillar']>('All');
  const [isExportingDora, setIsExportingDora] = useState(false);
  const [doraExportReceipt, setDoraExportReceipt] = useState<{
    reportId: string;
    readinessGrade: string;
    seal: string;
  } | null>(null);
  const [doraExportError, setDoraExportError] = useState<string | null>(null);

  // Real-time RPKI Hijack Monitor State (Bell + Immediate Pop-Up + Slide-Over Drawer)
  const [rpkiAnnouncements, setRpkiAnnouncements] = useState<RpkiInvalidAnnouncement[]>(
    INITIAL_RPKI_INVALID_ANNOUNCEMENTS
  );
  const [localMitigatedRpkiIds, setLocalMitigatedRpkiIds] = useState<string[]>([]);
  const [isRpkiDrawerOpen, setIsRpkiDrawerOpen] = useState<boolean>(false);
  const [isLiveBgpMonitorEnabled, setIsLiveBgpMonitorEnabled] = useState<boolean>(true);
  const [isArtexGapOverlayOpen, setIsArtexGapOverlayOpen] = useState<boolean>(false);
  const [artexOverlayFocus, setArtexOverlayFocus] = useState<{
    primitiveId: ArtexControlId | null;
    drawerOpen: boolean;
  }>({ primitiveId: null, drawerOpen: false });
  const [activeHijackPopup, setActiveHijackPopup] = useState<RpkiInvalidAnnouncement | null>(
    INITIAL_RPKI_INVALID_ANNOUNCEMENTS[0]
  );
  const [artexHandbookNotice, setArtexHandbookNotice] = useState<string | null>(null);

  const mitigatedRpkiAlertIds = useMemo(() => {
    const ids = new Set<string>(localMitigatedRpkiIds);
    activeRpkiRejections.forEach((r) => ids.add(r.alertId));
    return Array.from(ids);
  }, [localMitigatedRpkiIds, activeRpkiRejections]);

  const unmitigatedRpkiCount = useMemo(
    () => rpkiAnnouncements.filter((a) => !mitigatedRpkiAlertIds.includes(a.id)).length,
    [rpkiAnnouncements, mitigatedRpkiAlertIds]
  );

  const handleTriggerSimulatedHijack = useCallback(() => {
    setRpkiAnnouncements((prev) => {
      const regions: Array<'EMEA' | 'APAC' | 'AMER'> = ['APAC', 'EMEA', 'AMER'];
      const region = regions[prev.length % regions.length];
      const peeringByRegion = {
        APAC: 'BBIX Tokyo IX',
        EMEA: 'LINX LON1 London',
        AMER: 'IX.br São Paulo',
      };
      const monitorByRegion = {
        APAC: 'bmp-tyo-edge-01',
        EMEA: 'bmp-lon-edge-02',
        AMER: 'bmp-gru-edge-01',
      };
      const reasons: Array<RpkiInvalidAnnouncement['violationReason']> = [
        'Sub-Prefix Hijack',
        'Invalid Origin ASN',
        'MaxLength Exceeded',
      ];
      const octet2 = 110 + ((prev.length * 17) % 120);
      const octet3 = 40 + ((prev.length * 23) % 190);
      const rogueAsn = 61200 + prev.length * 19;
      const expectedAsn = region === 'EMEA' ? 24940 : region === 'APAC' ? 4775 : 15169;

      const freshAlert: RpkiInvalidAnnouncement = {
        id: `rpki-live-${Date.now().toString(36)}-${prev.length}`,
        prefix: `203.${octet2}.${octet3}.0/24`,
        region,
        peeringPoint: peeringByRegion[region],
        originAsn: rogueAsn,
        expectedRoaAsn: expectedAsn,
        violationReason: reasons[prev.length % reasons.length],
        bgpMonitorNode: monitorByRegion[region],
        detectedAtUtc: new Date().toISOString(),
        targetFirewallId: firewalls[prev.length % Math.max(1, firewalls.length)]?.id || 'fw-openbsd-01',
        asnPath: [
          { asn: 64512, org: 'AegisCore Edge' },
          { asn: 3356, org: 'Lumen Transit' },
          { asn: 6939, org: `${peeringByRegion[region]} Transit`, highRisk: true },
          { asn: rogueAsn, org: `Unauthorized Origin AS${rogueAsn}`, highRisk: true },
        ],
      };

      setActiveHijackPopup(freshAlert);
      return [freshAlert, ...prev].slice(0, 12);
    });
  }, [firewalls]);

  // Live real-time BGP BMP monitor feed: emits periodic Invalid prefix alerts when stream is active
  useEffect(() => {
    if (!isLiveBgpMonitorEnabled) return;
    const timer = window.setInterval(() => {
      handleTriggerSimulatedHijack();
    }, 28000);
    return () => window.clearInterval(timer);
  }, [isLiveBgpMonitorEnabled, handleTriggerSimulatedHijack]);

  const handleDispatchRouteMapRejection = (ann: RpkiInvalidAnnouncement, ttlHours: number = 4) => {
    const req = buildRpkiRouteMapRejectionRequest(ann, ttlHours);
    setLocalMitigatedRpkiIds((prev) => (prev.includes(ann.id) ? prev : [...prev, ann.id]));
    setActiveHijackPopup((prev) => (prev?.id === ann.id ? null : prev));
    setIsRpkiDrawerOpen(false);
    if (onInitiateRpkiRouteMapRejection) {
      onInitiateRpkiRouteMapRejection(req);
    }
  };

  const handleBatchRejectOpenRpki = (openList: RpkiInvalidAnnouncement[], ttlHours: number) => {
    if (openList.length === 0) return;
    const ids = openList.map((a) => a.id);
    setLocalMitigatedRpkiIds((prev) => Array.from(new Set([...prev, ...ids])));
    setActiveHijackPopup(null);
    setIsRpkiDrawerOpen(false);
    if (onInitiateRpkiRouteMapRejection) {
      openList.forEach((ann) => {
        onInitiateRpkiRouteMapRejection(buildRpkiRouteMapRejectionRequest(ann, ttlHours));
      });
    }
  };

  const handleDownloadArtexHandbook = () => {
    const result = generateArtexOperationalHandbookPdf({
      firewalls,
      edrSensors,
      telemetryEvents,
      snapshots: INITIAL_ARCHITECTURE_SNAPSHOTS,
      activeSnapshot: INITIAL_ARCHITECTURE_SNAPSHOTS[0],
      activeRpkiRejections,
      rpkiAnnouncements,
    });
    setArtexHandbookNotice(
      `Exported ${result.filename} (${result.pageCount} pages: diagrams, ARTEX control mappings, fleet & RPKI benchmarks).`
    );
    window.setTimeout(() => setArtexHandbookNotice(null), 6500);
  };
  
  // Selected firewall node for deep 24-hour KPI/KRI dossier modal
  const [selectedFirewallForDossier, setSelectedFirewallForDossier] = useState<FirewallNode | null>(null);
  // Carbon-Aware Security Scheduler (shifts deferrable YARA/ML/compliance workloads to low-carbon grid windows)
  const [carbonAwareSchedulerEnabled, setCarbonAwareSchedulerEnabled] = useState<boolean>(true);

  // Pre-calculate 24-hour packet processing health history & KPI/KRI for each firewall
  const firewallHealthTrends = useMemo(() => {
    const map = new Map<string, FirewallKpiKriData>();
    firewalls.forEach(f => {
      map.set(f.id, generateFirewall24hHealthHistory(f));
    });
    return map;
  }, [firewalls]);

  // Aggregate Fleet KPI & KRI metrics
  const fleetKpiKriSummary = useMemo(() => {
    let totalHealth = 0;
    let aggregatePps = 0;
    let elevatedKriCount = 0;
    let maxDrop = 0;

    firewallHealthTrends.forEach((data) => {
      totalHealth += data.avgHealth24h;
      aggregatePps += data.avgPps;
      if (data.kriRiskLevel !== 'LOW') elevatedKriCount++;
      if (data.peakDropPct > maxDrop) maxDrop = data.peakDropPct;
    });

    const fleetAvgHealth = firewalls.length > 0 
      ? (totalHealth / firewalls.length).toFixed(2) 
      : '99.10';

    return {
      fleetAvgHealth,
      aggregatePps: Math.round(aggregatePps),
      elevatedKriCount,
      maxDrop: maxDrop.toFixed(1)
    };
  }, [firewallHealthTrends, firewalls.length]);

  // Normalize firewalls and EDR into unified device records
  const unifiedDevices = useMemo(() => {
    return [
      ...firewalls.map(f => {
        const trend = firewallHealthTrends.get(f.id);
        return {
          id: f.id,
          name: f.name,
          type: 'Firewall' as const,
          subType: f.type.replace('_', ' ').toUpperCase(),
          os: f.osVersion,
          ip: f.ip,
          location: f.location,
          status: f.status === 'enforcing' ? 'nominal' : f.status === 'monitoring' ? 'nominal' : 'warning',
          rawStatus: f.status,
          uptime: f.uptime,
          uptimeSeconds: f.uptimeSeconds,
          cpuUsage: f.cpuUsage,
          memoryUsage: f.memoryUsage,
          latencyMs: f.latencyMs,
          packetLossPct: f.packetLossPct,
          detailMetrics: `${f.activeRulesCount} active rules · ${f.blockedToday.toLocaleString()} drops`,
          rawFirewall: f,
          trendData: trend
        };
      }),
      ...edrSensors.map(e => ({
        id: e.id,
        name: e.hostname,
        type: 'EDR Node' as const,
        subType: e.kernelEngine,
        os: e.os,
        ip: e.ip,
        location: 'Internal Fleet Enclave',
        status: e.status === 'online' ? 'nominal' : e.status === 'warning' ? 'warning' : 'quarantined',
        rawStatus: e.status,
        uptime: e.uptime,
        uptimeSeconds: e.uptimeSeconds,
        cpuUsage: e.cpuUsage,
        memoryUsage: e.memoryUsage,
        latencyMs: e.latencyMs,
        packetLossPct: e.packetLossPct,
        detailMetrics: `${e.activePidsCount} active PIDs · Threat score: ${e.anomalyScore}/100`,
        rawFirewall: null,
        trendData: null
      })),
    ];
  }, [firewalls, edrSensors, firewallHealthTrends]);

  const filteredDevices = useMemo(() => {
    return unifiedDevices.filter(d => {
      const matchesCategory = 
        filterCategory === 'all' || 
        (filterCategory === 'firewalls' && d.type === 'Firewall') ||
        (filterCategory === 'edr' && d.type === 'EDR Node');
      
      const matchesHealth = 
        filterHealth === 'all' || d.status === filterHealth;

      const matchesSearch = 
        d.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
        d.ip.includes(searchTerm) ||
        d.os.toLowerCase().includes(searchTerm.toLowerCase());

      return matchesCategory && matchesHealth && matchesSearch;
    });
  }, [unifiedDevices, filterCategory, filterHealth, searchTerm]);

  const avgLatency = (
    unifiedDevices.reduce((acc, d) => acc + d.latencyMs, 0) / Math.max(1, unifiedDevices.length)
  ).toFixed(2);

  const avgCpu = (
    unifiedDevices.reduce((acc, d) => acc + d.cpuUsage, 0) / Math.max(1, unifiedDevices.length)
  ).toFixed(1);

  // DORA (EU 2022/2554) Incident Readiness Scorecard Aggregation
  const doraReadiness = useMemo(() => {
    const total = Math.max(1, unifiedDevices.length);
    const nominalCount = unifiedDevices.filter((d) => d.status === 'nominal').length;
    const quarantinedCount = unifiedDevices.filter((d) => d.status === 'quarantined').length;
    const nominalRatioPct = (nominalCount / total) * 100;
    const fleetHealthNum = parseFloat(fleetKpiKriSummary.fleetAvgHealth) || 98.8;
    const avgUptimeDays =
      unifiedDevices.reduce((acc, d) => acc + (d.uptimeSeconds || 0), 0) / total / 86400;

    // Chapter II: System Uptime & ICT Risk Management (weighted 40%)
    const uptimeScore = Number(
      Math.min(100, Math.max(70, nominalRatioPct * 0.45 + fleetHealthNum * 0.55)).toFixed(1)
    );
    // Chapter III: Automated Recovery Metrics — RTO 42s / RPO 5s / SOAR Rollback (weighted 35%)
    const rtoSeconds = 42 + quarantinedCount * 6;
    const rpoSeconds = 5;
    const recoveryScore = Number(Math.max(82, 98.2 - quarantinedCount * 1.4).toFixed(1));
    // Chapter IV: Periodic Digital Operational Resilience Testing — TLPT & Pre-Flight Sandbox (weighted 25%)
    const tlptPassRatePct = 99.8;
    const testingScore = Number((97.4 - (fleetKpiKriSummary.elevatedKriCount > 1 ? 1.2 : 0)).toFixed(1));

    const compositeScore = Number(
      (uptimeScore * 0.4 + recoveryScore * 0.35 + testingScore * 0.25).toFixed(1)
    );

    const grade =
      compositeScore >= 95
        ? 'AUDIT-READY · TIER 1'
        : compositeScore >= 85
          ? 'COMPLIANT MONITORED'
          : 'REMEDIATION REQUIRED';

    return {
      nominalCount,
      total,
      avgUptimeDays: avgUptimeDays.toFixed(1),
      uptimeScore,
      rtoSeconds,
      rpoSeconds,
      recoveryScore,
      tlptPassRatePct,
      testingScore,
      compositeScore,
      grade,
    };
  }, [unifiedDevices, fleetKpiKriSummary]);

  const filteredCyberKpis = useMemo(() => {
    if (kpiPillarFilter === 'All') return CYBERSECURITY_KPI_CATALOG;
    return CYBERSECURITY_KPI_CATALOG.filter((k) => k.pillar === kpiPillarFilter);
  }, [kpiPillarFilter]);

  const handleExportDoraReport = async () => {
    setIsExportingDora(true);
    setDoraExportError(null);
    try {
      const response = await fetch('/api/dora/export-readiness', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          compositeScore: doraReadiness.compositeScore,
          uptimeScore: doraReadiness.uptimeScore,
          recoveryScore: doraReadiness.recoveryScore,
          testingScore: doraReadiness.testingScore,
          managedNodesCount: doraReadiness.total,
          rtoSeconds: doraReadiness.rtoSeconds,
          rpoSeconds: doraReadiness.rpoSeconds,
          tlptPassRatePct: doraReadiness.tlptPassRatePct,
        }),
      });
      if (!response.ok) {
        throw new Error('Failed to generate signed DORA attestation package.');
      }
      const data = await response.json();
      setDoraExportReceipt({
        reportId: data.reportId,
        readinessGrade: data.readinessGrade,
        seal: data.pqcCryptographicSeal,
      });

      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `${data.reportId || 'DORA-EU2022-2554-Audit'}.json`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } catch (err) {
      setDoraExportError(err instanceof Error ? err.message : 'Unable to export DORA compliance report.');
    } finally {
      setIsExportingDora(false);
    }
  };

  // Custom compact sparkline tooltip
  const SparklineTooltip = ({ active, payload }: any) => {
    if (active && payload && payload.length) {
      const data = payload[0].payload as PacketHealthPoint;
      return (
        <div className="bg-slate-950 border border-slate-750 p-1.5 rounded shadow-lg text-[10px] font-mono space-y-0.5 pointer-events-none">
          <div className="text-slate-400 font-bold">{data.hourLabel}</div>
          <div className="text-emerald-400">Health: <span className="font-bold">{data.health}%</span></div>
          <div className="text-cyan-300">{data.ppsRate.toLocaleString()} pps</div>
          <div className="text-amber-400">Drop: {data.dropPct}%</div>
        </div>
      );
    }
    return null;
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <HeartPulse className="w-5 h-5 text-emerald-400" />
            <span>Fleet System Health & Device Telemetry Dashboard</span>
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time multi-OS firewall health, EDR telemetry, and 24-hour packet processing sparklines with KPI/KRI diagnostics
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 self-start sm:self-auto">
          <RpkiHijackAlertBell
            unmitigatedCount={unmitigatedRpkiCount}
            isDrawerOpen={isRpkiDrawerOpen}
            isLiveStreamActive={isLiveBgpMonitorEnabled}
            onToggleDrawer={() => setIsRpkiDrawerOpen((v) => !v)}
            onSimulateLiveHijack={handleTriggerSimulatedHijack}
          />
          <button
            type="button"
            onClick={handleDownloadArtexHandbook}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-emerald-300 bg-slate-900 hover:bg-slate-800 border border-emerald-500/40 rounded-lg transition-colors whitespace-nowrap font-mono cursor-pointer shrink-0"
          >
            <FileText className="w-3.5 h-3.5 text-emerald-400" />
            <span>ARTEX Handbook (PDF)</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setArtexOverlayFocus({ primitiveId: null, drawerOpen: false });
              setIsArtexGapOverlayOpen(true);
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-cyan-300 bg-slate-900 hover:bg-slate-800 border border-cyan-500/40 rounded-lg transition-colors whitespace-nowrap font-mono cursor-pointer shrink-0"
          >
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
            <span>ARTEX Gap-Analysis</span>
          </button>
          <button
            type="button"
            onClick={() => onTriggerPingTest('all')}
            disabled={isPinging}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-lg shadow-sm transition-colors disabled:opacity-50 whitespace-nowrap font-mono cursor-pointer shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isPinging ? 'animate-spin' : ''}`} />
            {isPinging ? 'Polling Fleet Diagnostics...' : 'Poll All Devices'}
          </button>
        </div>
      </div>

      {artexHandbookNotice && (
        <div className="px-4 py-2.5 rounded-lg bg-emerald-950/30 border border-emerald-800 text-xs font-mono text-emerald-300 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{artexHandbookNotice}</span>
          </div>
          <button
            type="button"
            onClick={() => setArtexHandbookNotice(null)}
            aria-label="Dismiss ARTEX handbook export notice"
            className="text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Real-Time RPKI Hijack Immediate Pop-Up & Slide-Over Drawer */}
      <RpkiHijackPopupToast
        alert={activeHijackPopup}
        isMitigated={Boolean(activeHijackPopup && mitigatedRpkiAlertIds.includes(activeHijackPopup.id))}
        onDismiss={() => setActiveHijackPopup(null)}
        onOpenDrawer={() => {
          setActiveHijackPopup(null);
          setIsRpkiDrawerOpen(true);
        }}
        onInitiateRouteMapRejection={handleDispatchRouteMapRejection}
      />

      <RpkiHijackAlertDrawer
        isOpen={isRpkiDrawerOpen}
        onClose={() => setIsRpkiDrawerOpen(false)}
        announcements={rpkiAnnouncements}
        mitigatedAlertIds={mitigatedRpkiAlertIds}
        isLiveStreamActive={isLiveBgpMonitorEnabled}
        onToggleLiveStream={() => setIsLiveBgpMonitorEnabled((v) => !v)}
        onInitiateRouteMapRejection={handleDispatchRouteMapRejection}
        onRejectAllOpen={handleBatchRejectOpenRpki}
        onSimulateLiveHijack={handleTriggerSimulatedHijack}
      />

      {/* Aggregate Health & KPI/KRI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3.5 font-sans">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] font-medium text-slate-400 flex items-center gap-1">
            <Server className="w-3.5 h-3.5 text-cyan-400" />
            <span>Total Managed Nodes</span>
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-100">
            {unifiedDevices.length} <span className="text-xs font-normal text-slate-400">Nodes</span>
          </div>
          <div className="text-[10px] text-slate-400 font-mono">
            {firewalls.length} Firewalls · {edrSensors.length} EDR Agents
          </div>
        </div>

        {/* 24h Packet Health KPI */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] font-medium text-slate-400 flex items-center justify-between">
            <span className="flex items-center gap-1">
              <Activity className="w-3.5 h-3.5 text-emerald-400" />
              <span>24h Fleet Health (KPI)</span>
            </span>
            <span className="text-[10px] font-mono font-bold text-emerald-400">KPI TARGET &gt;98%</span>
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400">
            {fleetKpiKriSummary.fleetAvgHealth}%
          </div>
          <div className="text-[10px] text-emerald-400/80 font-mono flex items-center gap-1">
            <TrendingUp className="w-3 h-3 text-emerald-400" />
            <span>Optimal packet processing rate</span>
          </div>
        </div>

        {/* Aggregate Throughput KPI */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] font-medium text-slate-400 flex items-center gap-1">
            <Zap className="w-3.5 h-3.5 text-cyan-400" />
            <span>Fleet Throughput (KPI)</span>
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-cyan-300">
            {fleetKpiKriSummary.aggregatePps.toLocaleString()} <span className="text-xs font-normal text-slate-400">pps</span>
          </div>
          <div className="text-[10px] text-slate-400 font-mono">Mean aggregate transit velocity</div>
        </div>

        {/* Ingress Drop Spike KRI */}
        <div className={`bg-slate-900 border rounded-xl p-4 space-y-1 transition-colors ${
          fleetKpiKriSummary.elevatedKriCount > 0 ? 'border-amber-700/80 bg-amber-950/10' : 'border-slate-800'
        }`}>
          <div className="text-[11px] font-medium text-slate-400 flex items-center justify-between">
            <span className="flex items-center gap-1 text-amber-400">
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
              <span>Ingress Drop Risk (KRI)</span>
            </span>
            <span className="text-[10px] font-mono font-bold text-amber-400">KRI LIMIT &lt;10%</span>
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-amber-300">
            {fleetKpiKriSummary.maxDrop}% <span className="text-xs font-normal text-slate-400">Peak</span>
          </div>
          <div className="text-[10px] font-mono text-amber-400">
            {fleetKpiKriSummary.elevatedKriCount} Node elevated inspection queue
          </div>
        </div>

        {/* Mean Latency */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1 col-span-2 sm:col-span-1">
          <div className="text-[11px] font-medium text-slate-400 flex items-center gap-1">
            <Clock className="w-3.5 h-3.5 text-purple-400" />
            <span>Mean Socket Latency</span>
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-100">
            {avgLatency} <span className="text-xs font-normal text-slate-400">ms</span>
          </div>
          <div className="text-[10px] text-slate-400 font-mono">CPU Load: {avgCpu}% avg</div>
        </div>
      </div>

      {/* PREDICTIVE DIVERGENCE GAUGE — REAL-TIME TELEMETRY STANDARD DEVIATION & PROACTIVE INSTABILITY INDEX (D3.JS) */}
      <PredictiveDivergenceGaugeD3
        firewalls={firewalls}
        edrSensors={edrSensors}
        telemetryEvents={telemetryEvents}
      />

      {/* REAL-TIME AI INFERENCE GPU UTILIZATION, MODEL LATENCY & THERMAL DISTRIBUTION HEATMAP */}
      <GpuUtilizationMonitorWidget
        firewalls={firewalls}
        edrSensors={edrSensors}
        telemetryEvents={telemetryEvents}
      />

      {/* OPENSTACK HIGH AVAILABILITY ALERTING SERVICE (MARIADB GALERA QUORUM · RABBITMQ · PACEMAKER VIP · OVN RAFT) */}
      <OpenStackHighAvailabilityAlerting />

      {/* REAL-TIME OPENSTACK CONTROLLER HEALTH MONITOR (NOVA · NEUTRON · CINDER) */}
      <OpenStackControllerHealthMonitor />

      {/* OPENSHIFT / KUBERNETES CLUSTER HEALTH MONITOR (NODE READINESS · POD RESTART LOOPS · ETCD WAL LATENCY) */}
      <OpenShiftKubernetesClusterHealthMonitor />

      {/* OPENSTACK CLUSTER CAPACITY HEATMAP (RECHARTS COMPUTE NODE CONTENTION GRID) */}
      <OpenStackClusterCapacityHeatmap />

      {/* NEUTRON VIRTUAL NETWORK TOPOLOGY (D3 MULTI-TENANT ROUTERS · SUBNETS · PORTS · MTU MISMATCH) */}
      <NeutronVirtualNetworkTopologyCard />

      {/* ROUTING PROTOCOL HEALTH (DATACENTER BACKBONE BGP ADJACENCIES · ECMP DISTRIBUTION · IS-IS FLOODING) */}
      <RoutingProtocolHealthPanel />

      {/* REGIONAL RPKI TRUST MATRIX (D3.JS: APAC · EMEA · AMER ROA VALIDATION + ASN PATH DRILL-DOWN) */}
      <RegionalRpkiTrustMatrixD3
        invalidAnnouncements={rpkiAnnouncements}
        mitigatedAlertIds={mitigatedRpkiAlertIds}
        onInitiateRouteMapRejection={handleDispatchRouteMapRejection}
      />

      {/* DEDICATED THALES LUNA HSM-7 / NITROKEY NETHSM CLUSTER STATUS, AUTOMATED ROTATION & ENCRYPTED BACKUP PANEL */}
      <HsmClusterCommandPanel />

      {/* OPEN-SOURCE HSM (NETHSM / CRYPTECH) HEALTH & INTEGRITY MATRIX (D3.JS: HA SYNC · PED TAMPER HISTORY · ML-KEM-1024 LATENCY) */}
      <ThalesLunaHsmMatrixD3 telemetryEvents={telemetryEvents} />

      {/* ARTEX SECURITY FRAMEWORK INTEGRATION (D3.JS RADAR: DEFENSE PRIMITIVE ALIGNMENT & COVERAGE GAPS) */}
      <ArtexSecurityFrameworkPanelD3
        firewalls={firewalls}
        edrSensors={edrSensors}
        telemetryEvents={telemetryEvents}
        activeRpkiRejectionsCount={mitigatedRpkiAlertIds.length}
        unmitigatedRpkiCount={unmitigatedRpkiCount}
        onOpenGapAnalysisOverlay={() => {
          setArtexOverlayFocus({ primitiveId: null, drawerOpen: false });
          setIsArtexGapOverlayOpen(true);
        }}
        onSelectRadarPrimitive={(primitiveId) => {
          setArtexOverlayFocus({ primitiveId, drawerOpen: true });
          setIsArtexGapOverlayOpen(true);
        }}
      />

      {/* ARTEX OPERATIONAL TOPOLOGY MAP (D3.JS: REAL-TIME NODE-TO-NODE COVERAGE · GAP VS FULL COVERAGE) */}
      <ArtexOperationalTopologyMapD3
        firewalls={firewalls}
        edrSensors={edrSensors}
        telemetryEvents={telemetryEvents}
        unmitigatedRpkiCount={unmitigatedRpkiCount}
      />

      {/* RPKI BGP SECURITY MONITOR (REAL-TIME ROA VALIDATION · INVALID HIJACK & UNKNOWN PREFIX ALERTS) */}
      <RpkiBgpSecurityMonitorPanel />

      {/* FORENSIC DATABASE HEALTH — REAL-TIME POSTGRESQL INGESTION RATE, STORAGE UTILIZATION & SQL QUERY LATENCY */}
      <ForensicDatabaseHealthPanel />

      {/* CEPH STORAGE CLUSTER HEALTH MONITOR (OSD UTILIZATION · CRUSH MAP · MDS LATENCY · PG RECOVERY TIMELINE) */}
      <CephStorageClusterHealthPanel />

      {/* ENCRYPTION STANDARDS COVERAGE HEATMAP (RECHARTS: TLS 1.3 · mTLS · PQC-READY TUNNELS) */}
      <EncryptionStandardsCoverageHeatmap />

      {/* ZERO-TRUST mTLS & MULTI-LAYER ENCRYPTION POSTURE (SPIFFE/SPIRE · CEPH msgr2 · LUKS2 · MACsec · NIST PQC) */}
      <ZeroTrustCryptoPostureMatrix />

      {/* eBPF POLICY AUDITOR (LINUX XDP & TC-FILTER PROGRAMS · CIS BENCHMARK DEVIATION DETECTION) */}
      <EbpfPolicyAuditorPanel />

      {/* REGULATORY COMPLIANCE HEATMAP (OPENSTACK · CEPH · KUBERNETES · CIS BENCHMARKS & DORA DRIFT) */}
      <RegulatoryComplianceHeatmapWidget />

      {/* DORA INCIDENT READINESS SCORECARD (EU REGULATION 2022/2554) */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <FileCheck className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-bold text-slate-100">{t.dora.cardTitle}</h2>
              <span className="text-[10px] font-mono font-bold text-emerald-400">
                {doraReadiness.grade}
              </span>
            </div>
            <p className="text-xs text-slate-400">{t.dora.cardSubtitle}</p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="text-right font-mono">
              <div className="text-[10px] text-slate-500 uppercase">{t.dora.compositeLabel}</div>
              <div className="text-2xl font-bold tabular-nums text-emerald-400 leading-none">
                {doraReadiness.compositeScore}%
              </div>
            </div>
            <button
              type="button"
              onClick={handleExportDoraReport}
              disabled={isExportingDora}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-mono font-bold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{isExportingDora ? t.dora.exporting : t.dora.exportButton}</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {/* Pillar 1: System Uptime & ICT Risk */}
          <div className="bg-slate-950/90 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-slate-300 font-semibold">{t.dora.uptimePillar}</span>
              <span className="text-emerald-400 font-bold tabular-nums">{doraReadiness.uptimeScore}%</span>
            </div>
            <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
              <div
                className="h-full bg-emerald-400"
                style={{ width: `${doraReadiness.uptimeScore}%` }}
              />
            </div>
            <div className="grid grid-cols-2 gap-2 text-[11px] font-mono text-slate-400 pt-1">
              <div>
                <span className="text-slate-500 block">Nominal Fleet</span>
                <span className="text-slate-200 font-semibold tabular-nums">
                  {doraReadiness.nominalCount}/{doraReadiness.total} Nodes
                </span>
              </div>
              <div>
                <span className="text-slate-500 block">Mean Uptime</span>
                <span className="text-slate-200 font-semibold tabular-nums">
                  {doraReadiness.avgUptimeDays} days
                </span>
              </div>
            </div>
            <div className="text-[10px] font-mono text-slate-500 border-t border-slate-800/80 pt-2">
              Articles 5, 8, 9 &amp; 11 · Continuous ICT availability &amp; asset mapping
            </div>
          </div>

          {/* Pillar 2: Automated Recovery (RTO / RPO) */}
          <div className="bg-slate-950/90 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-slate-300 font-semibold">{t.dora.recoveryPillar}</span>
              <span className="text-cyan-300 font-bold tabular-nums">{doraReadiness.recoveryScore}%</span>
            </div>
            <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
              <div
                className="h-full bg-cyan-400"
                style={{ width: `${doraReadiness.recoveryScore}%` }}
              />
            </div>
            <div className="grid grid-cols-3 gap-2 text-[11px] font-mono text-slate-400 pt-1">
              <div>
                <span className="text-slate-500 block">RTO</span>
                <span className="text-cyan-300 font-semibold tabular-nums">{doraReadiness.rtoSeconds}s</span>
              </div>
              <div>
                <span className="text-slate-500 block">RPO</span>
                <span className="text-cyan-300 font-semibold tabular-nums">{doraReadiness.rpoSeconds}s</span>
              </div>
              <div>
                <span className="text-slate-500 block">Early Warn</span>
                <span className="text-emerald-400 font-semibold tabular-nums">&lt; 4h SLA</span>
              </div>
            </div>
            <div className="text-[10px] font-mono text-slate-500 border-t border-slate-800/80 pt-2">
              Articles 17–19 · CARP/pfsync failover &amp; automated SOAR rollback verified
            </div>
          </div>

          {/* Pillar 3: Periodic Resilience Testing (TLPT & Sandbox) */}
          <div className="bg-slate-950/90 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-slate-300 font-semibold">{t.dora.testingPillar}</span>
              <span className="text-emerald-400 font-bold tabular-nums">{doraReadiness.testingScore}%</span>
            </div>
            <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
              <div
                className="h-full bg-indigo-400"
                style={{ width: `${doraReadiness.testingScore}%` }}
              />
            </div>
            <div className="grid grid-cols-2 gap-2 text-[11px] font-mono text-slate-400 pt-1">
              <div>
                <span className="text-slate-500 block">Sandbox Pass</span>
                <span className="text-emerald-400 font-semibold tabular-nums">
                  {doraReadiness.tlptPassRatePct}% (0 regressions)
                </span>
              </div>
              <div>
                <span className="text-slate-500 block">TLPT Cycle</span>
                <span className="text-slate-200 font-semibold">TIBER-EU PASS</span>
              </div>
            </div>
            <div className="text-[10px] font-mono text-slate-500 border-t border-slate-800/80 pt-2">
              Articles 24–27 · PQC failover &amp; purple-team drills sealed with SLH-DSA-256f
            </div>
          </div>
        </div>

        {doraExportReceipt && (
          <div className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-800 text-xs font-mono text-emerald-300 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>
                {t.dora.exportedNotice} <strong>{doraExportReceipt.reportId}</strong>
              </span>
            </div>
            <span className="text-[10px] text-slate-400 truncate max-w-md">
              Seal: {doraExportReceipt.seal}
            </span>
          </div>
        )}

        {doraExportError && (
          <div className="p-3 rounded-lg bg-red-950/30 border border-red-800 text-xs font-mono text-red-300">
            {doraExportError}
          </div>
        )}
      </div>

      {/* DORA INCIDENT READINESS MATRIX (THREAT SEVERITY VS FINANCIAL IMPACT) */}
      <DoraRiskImpactMatrix firewalls={firewalls} edrSensors={edrSensors} />

      {/* DORA COMPLIANCE EVIDENCE LOCKER (WEEKLY REGULATORY AUDIT ARCHIVES + FIRESTORE SYNC) */}
      <DoraComplianceEvidenceLocker firewalls={firewalls} edrSensors={edrSensors} />

      {/* NIST CSF 2.0 & EU NIS2 CYBERSECURITY FRAMEWORK TRACKER */}
      <NistNis2FrameworkTracker firewalls={firewalls} edrSensors={edrSensors} />

      {/* AUTOMATED COMPLIANCE AUDIT TRAIL (DORA & PCI-DSS v4.0.1 TRACEABILITY) */}
      <ComplianceAuditTrail firewalls={firewalls} edrSensors={edrSensors} />

      {/* ENTERPRISE CYBERSECURITY KPI & KRI GOVERNANCE MATRIX */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800">
          <div>
            <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <Gauge className="w-4 h-4 text-cyan-400" />
              <span>{t.kpi.title}</span>
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">{t.kpi.subtitle}</p>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
            {(
              [
                'All',
                'Detection & Response',
                'Vulnerability & Patching',
                'Cryptography & Zero-Trust',
                'Resilience & DORA',
              ] as const
            ).map((pillar) => (
              <button
                key={pillar}
                type="button"
                onClick={() => setKpiPillarFilter(pillar)}
                className={`px-2.5 py-1 rounded-lg border transition-colors ${
                  kpiPillarFilter === pillar
                    ? 'bg-cyan-950/90 border-cyan-700 text-cyan-200 font-bold'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {pillar}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
          {filteredCyberKpis.map((kpi) => (
            <div
              key={kpi.id}
              className="bg-slate-950/90 border border-slate-800 rounded-lg p-3.5 flex flex-col justify-between space-y-2"
            >
              <div className="space-y-1">
                <div className="flex items-center justify-between text-[10px] font-mono">
                  <span className="text-cyan-400 font-bold">{kpi.code}</span>
                  <span
                    className={
                      kpi.status === 'Exceeding'
                        ? 'text-emerald-400 font-semibold'
                        : kpi.status === 'On Target'
                          ? 'text-cyan-300 font-semibold'
                          : 'text-amber-400 font-semibold'
                    }
                  >
                    {kpi.status}
                  </span>
                </div>
                <div className="text-xs font-semibold text-slate-100 leading-snug">{kpi.name}</div>
                <div className="flex items-baseline gap-2 pt-1 font-mono">
                  <span className="text-lg font-bold tabular-nums text-slate-100">
                    {kpi.currentValue}
                  </span>
                  <span className="text-[10px] text-slate-500">Target {kpi.targetBenchmark}</span>
                </div>
              </div>
              <div className="pt-2 border-t border-slate-800/80 space-y-1 text-[10px] font-mono">
                <div className="text-slate-400 truncate" title={kpi.formula}>
                  {kpi.formula}
                </div>
                <div className="text-slate-500">{kpi.frameworkMapping}</div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* SUSTAINABLE DATACENTER ENGINEERING & GREEN SECURITY OPERATIONS (ISO/IEC 30134 · EU EED 2023/1791) */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-3 border-b border-slate-800">
          <div>
            <div className="flex items-center gap-2">
              <Leaf className="w-4 h-4 text-emerald-400" />
              <h2 className="text-sm font-bold text-slate-100">
                Sustainable Datacenter Telemetry &amp; Green Security Operations (ISO/IEC 30134 · EU EED 2023/1791)
              </h2>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Measured datacenter power, water, and Scope 2/3 carbon engineering controls paired with kernel-bypass eBPF XDP packet inspection efficiency.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="text-[11px] font-mono text-slate-300 tabular-nums">
              Estimated Fleet Reduction:{' '}
              <span className="text-emerald-400 font-bold">
                {carbonAwareSchedulerEnabled
                  ? `-${Math.round(unifiedDevices.length * 412).toLocaleString()} kWh/yr (-${(unifiedDevices.length * 0.16).toFixed(1)} tCO₂e)`
                  : 'Baseline (0% deferral)'}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setCarbonAwareSchedulerEnabled(prev => !prev)}
              className={`px-3 py-1.5 rounded-lg text-xs font-mono font-semibold border transition-colors ${
                carbonAwareSchedulerEnabled
                  ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                  : 'bg-slate-950 border-slate-700 text-slate-400 hover:text-slate-200'
              }`}
            >
              Carbon-Aware SOC Scheduler: {carbonAwareSchedulerEnabled ? 'ACTIVE (24/7 CFE)' : 'OFF'}
            </button>
            {onNavigateToGreenDc && (
              <button
                type="button"
                onClick={onNavigateToGreenDc}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono font-bold bg-emerald-400 hover:bg-emerald-300 text-slate-950 transition-colors whitespace-nowrap"
              >
                <span>Open D3 Green Data Center</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3">
          {SUSTAINABLE_DATACENTER_METRICS.map(metric => (
            <div
              key={metric.id}
              className="bg-slate-950/90 border border-slate-800 rounded-lg p-3.5 flex flex-col justify-between space-y-2.5"
            >
              <div className="space-y-1">
                <div className="text-[10px] font-mono text-slate-500">{metric.standardRef}</div>
                <div className="text-xs font-semibold text-slate-200 leading-snug">{metric.kpi}</div>
                <div className="flex items-baseline gap-2 pt-1">
                  <span className="text-lg font-bold font-mono tabular-nums text-emerald-400">
                    {metric.aegisTarget}
                  </span>
                  <span className="text-[10px] font-mono text-slate-500">
                    vs {metric.industryAverage.split(' ')[0]} avg
                  </span>
                </div>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                {metric.engineeringMechanism}
              </p>
              <div className="pt-2 border-t border-slate-800/80 text-[10px] font-mono text-cyan-300">
                {metric.carbonImpact}
              </div>
            </div>
          ))}
        </div>

        <div className="text-[11px] font-mono text-slate-400 flex flex-wrap items-center justify-between gap-2 pt-1">
          <span>
            Active Carbon-Aware Policy:{' '}
            <strong className={carbonAwareSchedulerEnabled ? 'text-emerald-300' : 'text-amber-300'}>
              {carbonAwareSchedulerEnabled
                ? 'Deferrable YARA fleet sweeps, ML anomaly retraining & SLH-DSA archive sealing automatically routed to <120 gCO₂eq/kWh grid windows; real-time eBPF/PF containment remains zero-delay.'
                : 'Immediate execution enabled regardless of regional grid carbon intensity (higher Scope 2 footprint).'}
            </strong>
          </span>
          <span className="text-slate-500">EU EED Reporting · GHG Scope 2 &amp; 3 Ready</span>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 bg-slate-900 border border-slate-800 rounded-xl p-3">
        <div className="flex flex-wrap items-center gap-1.5 font-mono text-xs">
          <button
            type="button"
            onClick={() => setFilterCategory('all')}
            className={`px-3 py-1.5 rounded-lg transition-colors whitespace-nowrap ${
              filterCategory === 'all'
                ? 'bg-slate-800 text-cyan-400 font-bold shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-850'
            }`}
          >
            All Managed Nodes ({unifiedDevices.length})
          </button>
          <button
            type="button"
            onClick={() => setFilterCategory('firewalls')}
            className={`px-3 py-1.5 rounded-lg transition-colors whitespace-nowrap ${
              filterCategory === 'firewalls'
                ? 'bg-slate-800 text-cyan-400 font-bold shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-850'
            }`}
          >
            Firewalls ({firewalls.length})
          </button>
          <button
            type="button"
            onClick={() => setFilterCategory('edr')}
            className={`px-3 py-1.5 rounded-lg transition-colors whitespace-nowrap ${
              filterCategory === 'edr'
                ? 'bg-slate-800 text-cyan-400 font-bold shadow-sm'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-850'
            }`}
          >
            EDR Sensors ({edrSensors.length})
          </button>

          <span className="hidden md:inline-block w-px h-4 bg-slate-800 mx-2" />

          {/* Health status filter */}
          <button
            type="button"
            onClick={() => setFilterHealth('all')}
            className={`px-2.5 py-1 rounded-lg transition-colors whitespace-nowrap ${
              filterHealth === 'all' ? 'text-slate-200 font-bold' : 'text-slate-500 hover:text-slate-300'
            }`}
          >
            Any Health
          </button>
          <button
            type="button"
            onClick={() => setFilterHealth('nominal')}
            className={`px-2.5 py-1 rounded-lg transition-colors whitespace-nowrap ${
              filterHealth === 'nominal' ? 'text-emerald-400 font-bold' : 'text-slate-500 hover:text-slate-300'
            }`}
          >
            Nominal
          </button>
          <button
            type="button"
            onClick={() => setFilterHealth('warning')}
            className={`px-2.5 py-1 rounded-lg transition-colors whitespace-nowrap ${
              filterHealth === 'warning' ? 'text-amber-400 font-bold' : 'text-slate-500 hover:text-slate-300'
            }`}
          >
            Warning
          </button>
          <button
            type="button"
            onClick={() => setFilterHealth('quarantined')}
            className={`px-2.5 py-1 rounded-lg transition-colors whitespace-nowrap ${
              filterHealth === 'quarantined' ? 'text-red-400 font-bold' : 'text-slate-500 hover:text-slate-300'
            }`}
          >
            Quarantined
          </button>
        </div>

        <div className="relative min-w-[240px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search device by name, OS, IP..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
          />
        </div>
      </div>

      {/* Devices Health Table with 24-Hour Recharts Sparklines and KPI/KRI */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
        <div className="overflow-x-auto font-mono text-xs">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[11px]">
                <th className="py-3 px-3.5">Device Node</th>
                <th className="py-3 px-3">Class & Role</th>
                <th className="py-3 px-3">Status</th>
                <th className="py-3 px-3 min-w-[150px]">24h Packet Health (Recharts Sparkline)</th>
                <th className="py-3 px-3 min-w-[140px]">KPI / KRI Metrics</th>
                <th className="py-3 px-3">Uptime</th>
                <th className="py-3 px-3">CPU</th>
                <th className="py-3 px-3">RAM</th>
                <th className="py-3 px-3">Latency</th>
                <th className="py-3 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredDevices.map((device) => {
                const isWarning = device.status === 'warning';
                const isQuarantined = device.status === 'quarantined';
                const trend = device.trendData;
                const isFirewall = device.type === 'Firewall';

                const isDegradedTrend = trend && trend.avgHealth24h < 98.0;
                const strokeColor = isDegradedTrend ? '#f43f5e' : '#10b981';

                return (
                  <tr
                    key={device.id}
                    className="hover:bg-slate-850/60 transition-colors"
                  >
                    {/* Device Node & IP */}
                    <td className="py-3 px-3.5 whitespace-nowrap">
                      <div className="flex items-center gap-2.5">
                        <div className={`w-2 h-2 rounded-full shrink-0 ${
                          isQuarantined
                            ? 'bg-red-500 conn-indicator-critical'
                            : isWarning
                              ? 'bg-amber-400 conn-indicator-warning'
                              : 'bg-emerald-400 conn-indicator-nominal'
                        }`} />
                        <div>
                          <span className="font-bold text-slate-100 block">{device.name}</span>
                          <span className="text-[11px] text-slate-400">{device.ip} · {device.os}</span>
                        </div>
                      </div>
                    </td>

                    {/* Class & Subtype */}
                    <td className="py-3 px-3 whitespace-nowrap">
                      <span className="text-cyan-400 font-semibold">{device.type}</span>
                      <span className="text-[10px] text-slate-400 block">{device.subType}</span>
                    </td>

                    {/* Status Badge */}
                    <td className="py-3 px-3 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded text-[10px] uppercase font-bold ${
                        isQuarantined
                          ? 'bg-red-950 text-red-300 border border-red-800'
                          : isWarning
                            ? 'bg-amber-950 text-amber-300 border border-amber-800'
                            : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                      }`}>
                        {device.rawStatus}
                      </span>
                    </td>

                    {/* 24h Packet Processing Health Sparkline (Recharts) */}
                    <td className="py-2 px-3 whitespace-nowrap">
                      {isFirewall && trend ? (
                        <div 
                          className="flex items-center gap-2.5 cursor-pointer group"
                          onClick={() => setSelectedFirewallForDossier(device.rawFirewall)}
                          title="Click to inspect 24-hour packet processing telemetry and KPI/KRI breakdown"
                        >
                          <div className="w-28 sm:w-32 h-8 bg-slate-950/80 rounded border border-slate-800 p-0.5 group-hover:border-cyan-500/60 transition-colors">
                            <ResponsiveContainer width="100%" height="100%">
                              <AreaChart data={trend.history} margin={{ top: 1, right: 1, left: 1, bottom: 1 }}>
                                <defs>
                                  <linearGradient id={`spark-${device.id}`} x1="0" y1="0" x2="0" y2="1">
                                    <stop offset="0%" stopColor={strokeColor} stopOpacity={0.35} />
                                    <stop offset="100%" stopColor={strokeColor} stopOpacity={0.0} />
                                  </linearGradient>
                                </defs>
                                <YAxis domain={['dataMin - 1', 'dataMax + 1']} hide />
                                <Tooltip content={<SparklineTooltip />} />
                                <Area 
                                  type="monotone" 
                                  dataKey="health" 
                                  stroke={strokeColor} 
                                  strokeWidth={1.6} 
                                  fillOpacity={1} 
                                  fill={`url(#spark-${device.id})`} 
                                />
                              </AreaChart>
                            </ResponsiveContainer>
                          </div>
                          <div>
                            <div className="font-bold text-slate-100 flex items-center gap-1 text-[11px]">
                              <span>{trend.avgHealth24h}%</span>
                              {trend.healthDelta >= 0 ? (
                                <span className="text-[10px] text-emerald-400 font-semibold flex items-center">
                                  +{trend.healthDelta}%
                                </span>
                              ) : (
                                <span className="text-[10px] text-rose-400 font-semibold flex items-center">
                                  {trend.healthDelta}%
                                </span>
                              )}
                            </div>
                            <span className="text-[9px] text-slate-400 block">24h Mean Health</span>
                          </div>
                        </div>
                      ) : (
                        <div className="text-[11px] text-slate-500 italic">
                          Host Process Audit
                        </div>
                      )}
                    </td>

                    {/* KPI / KRI Telemetry Metrics */}
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      {isFirewall && trend ? (
                        <div className="space-y-1">
                          <div className="flex items-center gap-1.5">
                            <span className="text-[10px] font-bold text-cyan-300">
                              KPI: {Math.round(trend.avgPps / 1000)}k pps
                            </span>
                            <span className="text-[9px] text-slate-500">
                              (Peak {Math.round(trend.peakPps / 1000)}k)
                            </span>
                          </div>
                          <div className="flex items-center gap-1">
                            <span className={`px-1.5 py-0.2 rounded text-[9px] font-bold border ${
                              trend.kriRiskLevel === 'ELEVATED'
                                ? 'bg-amber-950 text-amber-300 border-amber-800 animate-pulse'
                                : trend.kriRiskLevel === 'HIGH'
                                ? 'bg-rose-950 text-rose-300 border-rose-800'
                                : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                            }`}>
                              KRI: {trend.kriRiskLevel} ({trend.peakDropPct}% Peak Drop)
                            </span>
                          </div>
                        </div>
                      ) : (
                        <span className="text-[10px] text-slate-400 font-mono">
                          {device.detailMetrics}
                        </span>
                      )}
                    </td>

                    {/* Uptime */}
                    <td className="py-3 px-3 text-slate-300 tabular-nums whitespace-nowrap">
                      {device.uptime}
                    </td>

                    {/* CPU Usage */}
                    <td className="py-3 px-3 tabular-nums whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <div className="w-12 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                          <div
                            className={`h-full ${
                              device.cpuUsage > 40 ? 'bg-red-400' : device.cpuUsage > 25 ? 'bg-amber-400' : 'bg-cyan-400'
                            }`}
                            style={{ width: `${Math.min(100, device.cpuUsage * 2)}%` }}
                          />
                        </div>
                        <span className="text-slate-200">{device.cpuUsage}%</span>
                      </div>
                    </td>

                    {/* Memory Usage */}
                    <td className="py-3 px-3 tabular-nums whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <div className="w-12 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                          <div
                            className={`h-full ${
                              device.memoryUsage > 65 ? 'bg-amber-400' : 'bg-indigo-400'
                            }`}
                            style={{ width: `${device.memoryUsage}%` }}
                          />
                        </div>
                        <span className="text-slate-200">{device.memoryUsage}%</span>
                      </div>
                    </td>

                    {/* Latency */}
                    <td className="py-3 px-3 tabular-nums whitespace-nowrap">
                      <span className={`font-semibold ${
                        device.latencyMs > 2.5 ? 'text-amber-400' : 'text-emerald-400'
                      }`}>
                        {device.latencyMs} ms
                      </span>
                    </td>

                    {/* Action */}
                    <td className="py-3 px-3 text-right whitespace-nowrap">
                      <div className="flex items-center justify-end gap-1.5">
                        {isFirewall && (
                          <button
                            type="button"
                            onClick={() => setSelectedFirewallForDossier(device.rawFirewall)}
                            className="px-2 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-cyan-300 rounded border border-slate-700 transition-colors flex items-center gap-1"
                            title="Open 24-Hour Packet Processing Health & KPI/KRI Dossier"
                          >
                            <BarChart3 className="w-3 h-3 text-cyan-400" />
                            <span>24h KPI</span>
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => onTriggerPingTest(device.id)}
                          className="px-2 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-300 rounded border border-slate-700 transition-colors"
                        >
                          Ping
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* DETAILED 24-HOUR PACKET PROCESSING HEALTH & KPI/KRI DOSSIER MODAL */}
      {selectedFirewallForDossier && (() => {
        const fw = selectedFirewallForDossier;
        const trend = firewallHealthTrends.get(fw.id) || generateFirewall24hHealthHistory(fw);

        return (
          <div className="fixed inset-0 z-50 bg-black/85 backdrop-blur-sm flex items-center justify-center p-3 sm:p-6 overflow-y-auto font-sans">
            <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-4xl max-h-[92vh] flex flex-col overflow-hidden shadow-2xl">
              {/* Modal Top Bar */}
              <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between bg-slate-950">
                <div className="flex items-center gap-3">
                  <div className="w-8 h-8 rounded-lg bg-cyan-950 border border-cyan-800 text-cyan-400 flex items-center justify-center">
                    <Activity className="w-4 h-4 text-cyan-400" />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <h2 className="text-base font-bold text-slate-100 font-mono">
                        {fw.name} · 24-Hour Packet Processing Health Dossier
                      </h2>
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800 font-bold uppercase">
                        {fw.type.replace('_', ' ')}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 font-mono">
                      {fw.ip} · {fw.osVersion} · Location: {fw.location}
                    </p>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => setSelectedFirewallForDossier(null)}
                  className="text-slate-400 hover:text-slate-200 p-1.5"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              {/* Modal Content */}
              <div className="p-6 overflow-y-auto flex-1 space-y-6 bg-slate-950/80">
                {/* KPI vs KRI Executive Scorecard */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono text-xs">
                  <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-1">
                    <span className="text-slate-500 text-[10px] block uppercase font-bold">24H MEAN HEALTH (KPI)</span>
                    <div className="text-xl font-bold text-emerald-400">{trend.avgHealth24h}%</div>
                    <span className="text-[10px] text-slate-400">Target: &gt; 98.00%</span>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-1">
                    <span className="text-slate-500 text-[10px] block uppercase font-bold">PACKET VELOCITY (KPI)</span>
                    <div className="text-xl font-bold text-cyan-300">{trend.avgPps.toLocaleString()} pps</div>
                    <span className="text-[10px] text-slate-400">Peak: {trend.peakPps.toLocaleString()} pps</span>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-1">
                    <span className="text-slate-500 text-[10px] block uppercase font-bold">PEAK INGRESS DROP (KRI)</span>
                    <div className="text-xl font-bold text-amber-300">{trend.peakDropPct}%</div>
                    <span className="text-[10px] text-slate-400">Mean: {trend.avgDropPct}% drops</span>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-1">
                    <span className="text-slate-500 text-[10px] block uppercase font-bold">STATE TABLE UTILIZATION</span>
                    <div className="text-xl font-bold text-purple-300">{trend.stateTableUtilizationPct}%</div>
                    <span className="text-[10px] text-slate-400">{fw.activeRulesCount} active rules</span>
                  </div>
                </div>

                {trend.kriAlertReason && (
                  <div className="p-3 rounded-lg bg-amber-950/30 border border-amber-800 text-amber-300 text-xs font-mono flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                    <span><strong>Active KRI Telemetry Flag:</strong> {trend.kriAlertReason}</span>
                  </div>
                )}

                {/* Primary Chart: 24-Hour Packet Processing Health Trend (%) */}
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3 font-sans">
                  <div className="flex items-center justify-between text-xs font-mono">
                    <div className="flex items-center gap-2">
                      <Activity className="w-4 h-4 text-emerald-400" />
                      <span className="font-bold text-slate-100">
                        24-Hour Composite Packet Processing Health Trend (%)
                      </span>
                    </div>
                    <div className="flex items-center gap-3 text-[11px] text-slate-400">
                      <span className="flex items-center gap-1">
                        <span className="w-2.5 h-0.5 bg-emerald-400 inline-block" /> Health Index
                      </span>
                      <span className="flex items-center gap-1">
                        <span className="w-2.5 h-0.5 bg-rose-500 inline-block" /> SLA Floor (96%)
                      </span>
                    </div>
                  </div>

                  <div className="h-48 w-full font-mono text-[10px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={trend.history} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                        <defs>
                          <linearGradient id="modalHealthGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#10b981" stopOpacity={0.4} />
                            <stop offset="95%" stopColor="#10b981" stopOpacity={0.0} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                        <XAxis dataKey="hour" stroke="#64748b" tickLine={false} />
                        <YAxis domain={[90, 100]} stroke="#64748b" tickLine={false} />
                        <Tooltip content={<SparklineTooltip />} />
                        <ReferenceLine y={96.0} stroke="#f43f5e" strokeDasharray="3 3" />
                        <Area 
                          type="monotone" 
                          dataKey="health" 
                          stroke="#10b981" 
                          strokeWidth={2} 
                          fillOpacity={1} 
                          fill="url(#modalHealthGrad)" 
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                {/* Secondary Chart: Packet Processing Velocity (pps) & Drop Rate (KRI) */}
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3 font-sans">
                  <div className="flex items-center justify-between text-xs font-mono">
                    <div className="flex items-center gap-2">
                      <Zap className="w-4 h-4 text-cyan-400" />
                      <span className="font-bold text-slate-100">
                        Ingress Velocity (pps) vs Packet Drop Rate (KRI)
                      </span>
                    </div>
                    <div className="flex items-center gap-3 text-[11px] text-slate-400">
                      <span className="flex items-center gap-1">
                        <span className="w-2.5 h-0.5 bg-cyan-400 inline-block" /> Ingress pps
                      </span>
                      <span className="flex items-center gap-1">
                        <span className="w-2.5 h-0.5 bg-amber-400 inline-block" /> Drop Rate %
                      </span>
                    </div>
                  </div>

                  <div className="h-44 w-full font-mono text-[10px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart data={trend.history} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                        <XAxis dataKey="hour" stroke="#64748b" tickLine={false} />
                        <YAxis stroke="#64748b" tickLine={false} />
                        <Tooltip content={<SparklineTooltip />} />
                        <Line 
                          type="monotone" 
                          dataKey="ppsRate" 
                          stroke="#06b6d4" 
                          strokeWidth={2} 
                          dot={false} 
                        />
                        <Line 
                          type="monotone" 
                          dataKey="dropPct" 
                          stroke="#f59e0b" 
                          strokeWidth={1.8} 
                          dot={false} 
                        />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                {/* Hardware Queues & Network Interfaces */}
                <div className="space-y-2 font-mono text-xs">
                  <span className="text-[11px] font-bold text-slate-400 uppercase">
                    Hardware Interface NIC Telemetry & Dynamic Tables
                  </span>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="bg-slate-900 p-3 rounded-lg border border-slate-800 space-y-1.5">
                      <span className="text-slate-400 font-semibold block text-[11px]">Physical Interfaces</span>
                      {fw.interfaces.map((iface, i) => (
                        <div key={i} className="flex justify-between text-[11px] border-b border-slate-800/80 pb-1 last:border-0">
                          <span className="text-cyan-300 font-bold">{iface.name}</span>
                          <span className="text-slate-400">Rx: {iface.rxBytes} · Tx: {iface.txBytes}</span>
                        </div>
                      ))}
                    </div>

                    <div className="bg-slate-900 p-3 rounded-lg border border-slate-800 space-y-1.5">
                      <span className="text-slate-400 font-semibold block text-[11px]">Active Kernel Tables</span>
                      {fw.activeDynamicTables.map((tbl, i) => (
                        <div key={i} className="flex justify-between text-[11px] border-b border-slate-800/80 pb-1 last:border-0">
                          <span className="text-amber-300 font-bold">&lt;{tbl.tableName}&gt;</span>
                          <span className="text-slate-400">{tbl.entryCount} active quarantined CIDRs</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </div>

              {/* Modal Footer */}
              <div className="px-6 py-3.5 bg-slate-950 border-t border-slate-800 flex justify-between items-center font-mono text-xs">
                <span className="text-slate-400">
                  Continuous 24h rolling packet buffer attestation
                </span>
                <button
                  type="button"
                  onClick={() => {
                    onTriggerPingTest(fw.id);
                  }}
                  className="px-3.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold transition-colors"
                >
                  Send Diagnostic Ping Probe
                </button>
              </div>
            </div>
          </div>
        );
      })()}

      {/* ARTEX Security Framework Gap-Analysis Overlay (D3.js Node Coverage Delta Matrix & Drill-Down Drawer) */}
      <ArtexGapAnalysisOverlayD3
        isOpen={isArtexGapOverlayOpen}
        onClose={() => setIsArtexGapOverlayOpen(false)}
        firewalls={firewalls}
        edrSensors={edrSensors}
        telemetryEvents={telemetryEvents}
        unmitigatedRpkiCount={unmitigatedRpkiCount}
        initialPrimitiveId={artexOverlayFocus.primitiveId}
        initialDrawerOpen={artexOverlayFocus.drawerOpen}
      />
    </div>
  );
};
