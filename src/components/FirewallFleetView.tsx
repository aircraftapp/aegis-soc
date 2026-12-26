import React, { useState, useMemo, useEffect, useRef, useCallback, useDeferredValue } from 'react';
import { 
  Shield, 
  Terminal, 
  Plus, 
  Trash2, 
  Copy, 
  Check, 
  RefreshCw, 
  ExternalLink,
  Layers,
  ArrowUpDown,
  Lock,
  Search,
  Zap,
  Activity,
  AlertTriangle,
  Sliders,
  Play,
  Cpu,
  Server,
  X,
  Filter,
  CheckCircle2,
  AlertOctagon,
  Network,
  Globe,
  Building2,
  FlaskConical,
  BellRing,
  Radio,
  Download,
  FileCheck2,
} from 'lucide-react';
import { FirewallNode, FirewallType, EdrSensor, AdaptiveFirewallRule } from '../types/security';
import { NsxControlPlanePanel, NsxFleetSyncSummary } from './NsxControlPlanePanel';
import { AsnGeofencingPolicyPanel } from './AsnGeofencingPolicyPanel';
import { EbpfBsdOpenBgpdReplacementHub } from './EbpfBsdOpenBgpdReplacementHub';
import { RpkiRouteMapRejectionRequest } from './RpkiHijackAlertCenter';
import { FirewallRuleUsageChart, RuleSyncStatus } from './FirewallRuleUsageChart';
import { OpenBsdCarpHaPanel } from './OpenBsdCarpHaPanel';
import { Bsd2026FleetTemplatesPanel } from './Bsd2026FleetTemplatesPanel';
import {
  FirewallZoneMicrosegPanel,
  ZoneMicrosegSummary,
  ZoneSubnetFilter,
} from './FirewallZoneMicrosegPanel';
import { FirewallGeoOverlayIntelPanel } from './FirewallGeoOverlayIntelPanel';
import { FirewallRuleHitMiniBarD3, MiniRuleHitDatum } from './FirewallRuleHitMiniBarD3';
import {
  FirewallRuleHitTrendD3,
  SocVolumetricAlertPayload,
  TrendWindow,
} from './FirewallRuleHitTrendD3';
import { SecurityZoneFilterDropdown } from './SecurityZoneFilterDropdown';
import type { GlobalDenyListEntry } from '../data/complianceAuditLogData';
import {
  exportSignedFirewallPolicyAuditJson,
  SignedFirewallAuditReceipt,
} from '../utils/firewallPolicyAuditExport';
import { isValidIpv4Address, isValidIpv4Cidr } from '../utils/ipCidrFilter';
import { HyperscaleFleetCommandBar, CanaryRolloutState } from './HyperscaleFleetCommandBar';
import { MultiOsFleetSyncStatusBar } from './MultiOsFleetSyncStatusBar';
import { VirtualizedFirewallList } from './VirtualizedFirewallList';
import {
  INITIAL_TENANTS,
  FLEET_REGIONS,
  FleetRegionId,
  TenantDefinition,
  TenantAggregate,
  FleetRegionAggregate,
  HyperscaleFirewallRecord,
  buildHyperscaleFirewallFleet,
  buildNodesForProvisionedTenant,
  hydrateHyperscaleNode,
} from '../utils/hyperscaleFirewallFleet';
import { useI18n } from '../i18n/translations';
import { useAccessControl } from '../context/AccessControlContext';
import type { PolicySecurityZone } from '../lib/accessControl';

interface FirewallFleetViewProps {
  firewalls: FirewallNode[];
  selectedFwId: string | null;
  onSelectFw: (id: string) => void;
  onInjectIpToTable: (fwId: string, tableName: string, ip: string) => void;
  onRemoveIpFromTable: (fwId: string, tableName: string, ip: string) => void;
  onOpenRuleSynthesizer: () => void;
  edrSensors?: EdrSensor[];
  rpkiRouteMapRejections?: RpkiRouteMapRejectionRequest[];
  onRemoveRpkiRouteMapRejection?: (alertId: string) => void;
  globalDenyList?: GlobalDenyListEntry[];
  onQuarantineToGlobalDenyList?: (entry: {
    indicator: string;
    type: 'IPv4' | 'SHA256';
    severity: 'critical' | 'high' | 'medium';
    reason: string;
  }) => void;
  onRemoveFromGlobalDenyList?: (indicator: string) => void;
  onDispatchSocVolumetricAlert?: (payload: SocVolumetricAlertPayload) => void;
}

export const FirewallFleetView: React.FC<FirewallFleetViewProps> = ({
  firewalls,
  selectedFwId,
  onSelectFw,
  onInjectIpToTable,
  onRemoveIpFromTable,
  onOpenRuleSynthesizer,
  edrSensors = [],
  rpkiRouteMapRejections = [],
  onRemoveRpkiRouteMapRejection,
  globalDenyList = [],
  onQuarantineToGlobalDenyList,
  onRemoveFromGlobalDenyList,
  onDispatchSocVolumetricAlert,
}) => {
  const { t } = useI18n();
  const { activeSubject, evaluateAndLogAccess } = useAccessControl();
  const [focusedTrendPolicy, setFocusedTrendPolicy] = useState<{
    id: string;
    name: string;
    hitCount24h: number;
  } | null>(null);
  const [cardSourceIpFilter, setCardSourceIpFilter] = useState<string>('');
  const [rbacDenialBanner, setRbacDenialBanner] = useState<{
    action: string;
    policyId: string;
    reason: string;
  } | null>(null);
  // View mode switcher: 'nodes' | 'asn_geofencing' | 'oss_ebpf_bsd' | 'bsd_2026_templates' | 'adaptive' | 'nsx'
  const [viewMode, setViewMode] = useState<
    'nodes' | 'asn_geofencing' | 'oss_ebpf_bsd' | 'bsd_2026_templates' | 'adaptive' | 'nsx'
  >('nodes');
  const [filterType, setFilterType] = useState<string>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [newIpInput, setNewIpInput] = useState('198.51.100.187');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [cliOutput, setCliOutput] = useState<string | null>(null);
  const [localQuarantinedIps, setLocalQuarantinedIps] = useState<string[]>([]);
  const [cardSocAutoAlertArmed, setCardSocAutoAlertArmed] = useState<boolean>(false);
  const [cardTrendWindow, setCardTrendWindow] = useState<TrendWindow>('24h');
  const [cardShowThresholdLine, setCardShowThresholdLine] = useState<boolean>(true);
  const [cardSyncedCrosshairSlot, setCardSyncedCrosshairSlot] = useState<number | null>(null);
  const [isExportingSignedAudit, setIsExportingSignedAudit] = useState<boolean>(false);
  const [lastSignedAuditReceipt, setLastSignedAuditReceipt] =
    useState<SignedFirewallAuditReceipt | null>(null);
  const [nodeMicrosegSummaries, setNodeMicrosegSummaries] = useState<
    Record<string, ZoneMicrosegSummary>
  >({});
  const [cardSecurityZoneFilter, setCardSecurityZoneFilter] =
    useState<ZoneSubnetFilter>('IT_CAMPUS');
  const [cardZoneCounts, setCardZoneCounts] = useState<{
    total: number;
    IT_CAMPUS: number;
    DMZ: number;
    OT_SUBNETS: number;
  }>({ total: 10, IT_CAMPUS: 3, DMZ: 4, OT_SUBNETS: 3 });

  // Multi-Tenant Hyperscale Control Plane (+15,000 Firewalls) State
  const [isHyperscaleMode, setIsHyperscaleMode] = useState<boolean>(true);
  const [tenants, setTenants] = useState<TenantDefinition[]>(INITIAL_TENANTS);
  const [customTenantRecords, setCustomTenantRecords] = useState<HyperscaleFirewallRecord[]>([]);
  const [selectedTenantId, setSelectedTenantId] = useState<string | 'ALL'>('ALL');
  const [selectedRegion, setSelectedRegion] = useState<FleetRegionId | 'ALL'>('ALL');
  const [healthFilter, setHealthFilter] = useState<'all' | 'drift' | 'degraded' | 'enforcing'>('all');
  const [syncedTenantTimestamps, setSyncedTenantTimestamps] = useState<Record<string, string>>({});
  const [hyperscaleTableOverrides, setHyperscaleTableOverrides] = useState<
    Record<string, { added: Record<string, string[]>; removed: Record<string, string[]> }>
  >({});
  const rolloutTimersRef = useRef<number[]>([]);
  const [rolloutState, setRolloutState] = useState<CanaryRolloutState>({
    phase: 'idle',
    progressPct: 0,
    syncedNodesCount: 0,
    targetNodesCount: 15000,
    activeWaveLabel: 'Ready',
    tenantScopeLabel: 'All Tenants (Global)',
  });

  // Per-node firewall rule synchronization status (drives smooth CSS transition badges)
  const syncTimersRef = useRef<Record<string, number>>({});
  const [nodeSyncStates, setNodeSyncStates] = useState<
    Record<string, { state: RuleSyncStatus; lastSyncedAt: string; latencyMs: number }>
  >(() => {
    const initial: Record<
      string,
      { state: RuleSyncStatus; lastSyncedAt: string; latencyMs: number }
    > = {};
    firewalls.forEach((fw, idx) => {
      const hasDrift =
        fw.status === 'degraded' || fw.status === 'monitoring' || idx === 2;
      initial[fw.id] = {
        state: hasDrift ? 'drift' : 'synced',
        lastSyncedAt: hasDrift ? '14m ago' : 'Just synced',
        latencyMs: Math.max(1, Math.round(fw.latencyMs * 2.4)),
      };
    });
    return initial;
  });

  useEffect(() => {
    setNodeSyncStates((prev) => {
      let changed = false;
      const next = { ...prev };
      firewalls.forEach((fw) => {
        if (!next[fw.id]) {
          changed = true;
          next[fw.id] = {
            state: fw.status === 'degraded' ? 'drift' : 'synced',
            lastSyncedAt: 'Just synced',
            latencyMs: Math.max(1, Math.round(fw.latencyMs * 2.4)),
          };
        }
      });
      return changed ? next : prev;
    });
  }, [firewalls]);

  useEffect(() => {
    return () => {
      Object.values(syncTimersRef.current).forEach((timerId) => {
        window.clearTimeout(timerId);
      });
      rolloutTimersRef.current.forEach((timerId) => {
        window.clearTimeout(timerId);
      });
    };
  }, []);

  const triggerNodeRuleSync = useCallback((fwId: string) => {
    if (syncTimersRef.current[fwId]) {
      window.clearTimeout(syncTimersRef.current[fwId]);
    }
    setNodeSyncStates((prev) => ({
      ...prev,
      [fwId]: {
        state: 'syncing',
        lastSyncedAt: 'Pushing rules…',
        latencyMs: prev[fwId]?.latencyMs ?? 4,
      },
    }));

    syncTimersRef.current[fwId] = window.setTimeout(() => {
      const utcStamp = new Date().toISOString().slice(11, 19) + 'Z';
      setNodeSyncStates((prev) => ({
        ...prev,
        [fwId]: {
          state: 'synced',
          lastSyncedAt: utcStamp,
          latencyMs: Math.max(1, Math.min(18, (prev[fwId]?.latencyMs ?? 4))),
        },
      }));
      delete syncTimersRef.current[fwId];
    }, 760);
  }, []);

  const [cardDryRunOpen, setCardDryRunOpen] = useState(false);

  // Unified VMware NSX-T & NSX Advanced Load Balancer (Avi) Fleet Policy Synchronization State
  const [nsxAviSyncState, setNsxAviSyncState] = useState<{
    status: 'synced' | 'syncing' | 'drift';
    lastSyncedUtc: string;
    nsxTPolicyCount: number;
    aviAlbPolicyCount: number;
    revision: number;
    detail: string;
  }>({
    status: 'drift',
    lastSyncedUtc: '1 staged Avi ALB diff',
    nsxTPolicyCount: 3,
    aviAlbPolicyCount: 4,
    revision: 18,
    detail: 'NSX-T 4.2 DFW/T0 synced · NSX-ALB-07 VirtualService backend pool staged for fleet push',
  });

  const nsxFleetNodes = useMemo(
    () => firewalls.filter((fw) => fw.type === 'vmware_nsxt' || fw.type === 'vmware_nsx_advanced'),
    [firewalls]
  );

  const handleNsxControlPlaneSynced = useCallback(
    (summary: NsxFleetSyncSummary) => {
      nsxFleetNodes.forEach((fw) => triggerNodeRuleSync(fw.id));
      setNsxAviSyncState({
        status: 'synced',
        lastSyncedUtc: summary.timestampUtc,
        nsxTPolicyCount: summary.nsxTPolicyCount,
        aviAlbPolicyCount: summary.aviAlbPolicyCount,
        revision: summary.revision,
        detail: summary.detail,
      });
    },
    [nsxFleetNodes, triggerNodeRuleSync]
  );

  const triggerNsxAndAviSync = useCallback(() => {
    setNsxAviSyncState((prev) => ({
      ...prev,
      status: 'syncing',
      detail: 'Synchronizing NSX-T /policy/api/v1 & Avi ALB /api/wafpolicy across fleet nodes…',
    }));
    nsxFleetNodes.forEach((fw) => triggerNodeRuleSync(fw.id));

    const timerId = window.setTimeout(() => {
      const utcStamp = new Date().toISOString().slice(11, 19) + 'Z';
      setNsxAviSyncState((prev) => {
        const nextRev = prev.revision + 1;
        return {
          status: 'synced',
          lastSyncedUtc: utcStamp,
          nsxTPolicyCount: prev.nsxTPolicyCount,
          aviAlbPolicyCount: prev.aviAlbPolicyCount,
          revision: nextRev,
          detail: `Dual-API sync committed (${prev.nsxTPolicyCount} NSX-T DFW/T0 + ${prev.aviAlbPolicyCount} Avi ALB WAF policies · rev ${nextRev})`,
        };
      });
      setCliOutput(
        `[NSX-T & AVI ALB POLICY SYNC · ${utcStamp}]\n` +
          `PATCH https://nsx-mgr.aegiscore.eu/policy/api/v1/infra/domains/default/security-policies -> 200 OK (3 DFW/T0 policies synced)\n` +
          `POST  https://avi-ctrl.aegiscore.eu/api/wafpolicy + /api/virtualservice -> 200 OK (4 ATP/Avi WAF policies synced)\n` +
          `Bound Firewall Fleet Nodes Updated: ${nsxFleetNodes.map((n) => `${n.name} (${n.ip})`).join(', ') || 'NSX-T Edge & Avi SE Pool'}`
      );
    }, 680);
    syncTimersRef.current['nsx-avi-dual'] = timerId;
  }, [nsxFleetNodes, triggerNodeRuleSync]);

  const triggerFleetRuleSync = useCallback(() => {
    firewalls.forEach((fw, index) => {
      window.setTimeout(() => {
        triggerNodeRuleSync(fw.id);
      }, index * 70);
    });
    triggerNsxAndAviSync();
  }, [firewalls, triggerNodeRuleSync, triggerNsxAndAviSync]);

  const isCanaryRollingOut =
    rolloutState.phase === 'wave1_canary' ||
    rolloutState.phase === 'wave2_early' ||
    rolloutState.phase === 'wave3_regional' ||
    rolloutState.phase === 'wave4_global';

  const isAnyNodeSyncing = useMemo(
    () =>
      isCanaryRollingOut ||
      Object.values(nodeSyncStates).some((s) => s.state === 'syncing') ||
      nsxAviSyncState.status === 'syncing',
    [isCanaryRollingOut, nodeSyncStates, nsxAviSyncState.status]
  );

  // Simulated local sensor overrides for testing EDR anomaly spikes
  const [simulatedScoreSpikes, setSimulatedScoreSpikes] = useState<Record<string, number>>({});

  // Adaptive Rules State
  const [adaptiveRules, setAdaptiveRules] = useState<AdaptiveFirewallRule[]>([
    {
      id: 'ARL-001',
      name: 'EDR Anomaly Score Spike Quarantine',
      conditionMetric: 'anomalyScore',
      conditionOperator: '>',
      thresholdValue: 50,
      targetSensorHostname: 'ALL_HOSTS',
      associatedFirewallId: 'fw-openbsd-01',
      firewallZone: 'Internal LAN',
      restrictiveAction: 'BLOCK_IP_TABLE',
      generatedRuleSnippet: 'table <bruteforce> persist { $BREACH_IP }\nblock in quick on em0 from <bruteforce> to any\npass out quick on em0 proto { tcp, udp } to 10.0.0.1 port 514 # Syslog EDR Heartbeat only',
      isEnabled: true,
      isTriggered: false,
      lastEvaluatedTime: 'Just now',
    },
    {
      id: 'ARL-002',
      name: 'OT SCADA Purdue Level 2 Process Flood Interlock',
      conditionMetric: 'suspiciousEventsCount',
      conditionOperator: '>=',
      thresholdValue: 2,
      targetSensorHostname: 'ALL_HOSTS',
      associatedFirewallId: 'fw-hirschmann-01',
      firewallZone: 'OT SCADA Purdue Level 2',
      restrictiveAction: 'PORT_ISOLATION',
      generatedRuleSnippet: '# Hirschmann Tofino Zone Lock\nblock in quick proto tcp to any port { 502, 44818, 4840 } # Modbus, EtherNet/IP, OPC-UA\nallow in quick proto tcp from 10.100.2.10 to any port 102 # Read-Only S7 Comm',
      isEnabled: true,
      isTriggered: false,
      lastEvaluatedTime: 'Just now',
    },
    {
      id: 'ARL-003',
      name: 'Kernel Drift & Host Warning Throttle',
      conditionMetric: 'quarantineStatus',
      conditionOperator: '==',
      thresholdValue: 'warning',
      targetSensorHostname: 'ALL_HOSTS',
      associatedFirewallId: 'fw-freebsd-01',
      firewallZone: 'DMZ',
      restrictiveAction: 'RATE_LIMIT_ZONE',
      generatedRuleSnippet: 'ipfw pipe 1 config bw 64Kbit/s queue 10\nipfw table 2 add $BREACH_IP/32 0\nipfw add 100 pipe 1 ip from table(2) to any in',
      isEnabled: true,
      isTriggered: false,
      lastEvaluatedTime: 'Just now',
    },
    {
      id: 'ARL-004',
      name: 'High CPU DDoS & Beacon Quarantine Enclave',
      conditionMetric: 'cpuUsage',
      conditionOperator: '>',
      thresholdValue: 80,
      targetSensorHostname: 'ALL_HOSTS',
      associatedFirewallId: 'fw-paloalto-01',
      firewallZone: 'Cloud VPC',
      restrictiveAction: 'ENFORCE_PQC_ENCLAVE',
      generatedRuleSnippet: 'set address-group DAG-Quarantine-AI member $BREACH_IP\nset rulebase security rules Enforce-PQC-Tunnel source DAG-Quarantine-AI action allow profile Kyber1024-Strict\ncommit',
      isEnabled: true,
      isTriggered: false,
      lastEvaluatedTime: 'Just now',
    }
  ]);

  // Modal State for Creating a New Adaptive Rule
  const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);
  const [newRuleName, setNewRuleName] = useState('');
  const [newMetric, setNewMetric] = useState<AdaptiveFirewallRule['conditionMetric']>('anomalyScore');
  const [newOperator, setNewOperator] = useState<AdaptiveFirewallRule['conditionOperator']>('>');
  const [newThreshold, setNewThreshold] = useState<number | string>(50);
  const [newTargetSensor, setNewTargetSensor] = useState('ALL_HOSTS');
  const [newAssociatedFw, setNewAssociatedFw] = useState(firewalls[0]?.id || 'fw-openbsd-01');
  const [newZone, setNewZone] = useState<AdaptiveFirewallRule['firewallZone']>('Internal LAN');
  const [newAction, setNewAction] = useState<AdaptiveFirewallRule['restrictiveAction']>('BLOCK_IP_TABLE');

  // Real-time evaluation of Adaptive Rules against EDR sensors
  const effectiveSensors = useMemo(() => {
    return edrSensors.map(sensor => {
      const spikedScore = simulatedScoreSpikes[sensor.id];
      if (spikedScore !== undefined) {
        return {
          ...sensor,
          anomalyScore: spikedScore,
          status: (spikedScore > 50 ? 'warning' : sensor.status) as EdrSensor['status']
        };
      }
      return sensor;
    });
  }, [edrSensors, simulatedScoreSpikes]);

  const evaluatedRules = useMemo(() => {
    return adaptiveRules.map(rule => {
      if (!rule.isEnabled) {
        return { ...rule, isTriggered: false, breachingHostDetails: undefined };
      }

      // Filter candidate sensors
      const candidates = rule.targetSensorHostname === 'ALL_HOSTS'
        ? effectiveSensors
        : effectiveSensors.filter(s => s.hostname === rule.targetSensorHostname || s.id === rule.targetSensorHostname);

      // Check condition
      let breachingSensor: EdrSensor | undefined;
      let observedVal: number | string = 0;

      for (const sensor of candidates) {
        if (rule.conditionMetric === 'anomalyScore') {
          observedVal = sensor.anomalyScore;
          const thresh = Number(rule.thresholdValue);
          if (
            (rule.conditionOperator === '>' && sensor.anomalyScore > thresh) ||
            (rule.conditionOperator === '>=' && sensor.anomalyScore >= thresh) ||
            (rule.conditionOperator === '<' && sensor.anomalyScore < thresh) ||
            (rule.conditionOperator === '==' && sensor.anomalyScore === thresh)
          ) {
            breachingSensor = sensor;
            break;
          }
        } else if (rule.conditionMetric === 'suspiciousEventsCount') {
          observedVal = sensor.suspiciousEvents.length;
          const thresh = Number(rule.thresholdValue);
          if (
            (rule.conditionOperator === '>' && sensor.suspiciousEvents.length > thresh) ||
            (rule.conditionOperator === '>=' && sensor.suspiciousEvents.length >= thresh) ||
            (rule.conditionOperator === '<' && sensor.suspiciousEvents.length < thresh) ||
            (rule.conditionOperator === '==' && sensor.suspiciousEvents.length === thresh)
          ) {
            breachingSensor = sensor;
            break;
          }
        } else if (rule.conditionMetric === 'cpuUsage') {
          observedVal = sensor.cpuUsage;
          const thresh = Number(rule.thresholdValue);
          if (
            (rule.conditionOperator === '>' && sensor.cpuUsage > thresh) ||
            (rule.conditionOperator === '>=' && sensor.cpuUsage >= thresh) ||
            (rule.conditionOperator === '<' && sensor.cpuUsage < thresh) ||
            (rule.conditionOperator === '==' && sensor.cpuUsage === thresh)
          ) {
            breachingSensor = sensor;
            break;
          }
        } else if (rule.conditionMetric === 'quarantineStatus') {
          observedVal = sensor.status;
          if (rule.conditionOperator === '==' && sensor.status === String(rule.thresholdValue)) {
            breachingSensor = sensor;
            break;
          }
        }
      }

      if (breachingSensor) {
        return {
          ...rule,
          isTriggered: true,
          breachingHostDetails: {
            hostname: breachingSensor.hostname,
            ip: breachingSensor.ip,
            observedValue: observedVal,
          }
        };
      }

      return {
        ...rule,
        isTriggered: false,
        breachingHostDetails: undefined,
      };
    });
  }, [adaptiveRules, effectiveSensors]);

  const triggeredCount = evaluatedRules.filter(r => r.isTriggered).length;

  // Hyperscale Multi-Tenant Fleet Engine (+15,000 Firewalls across Isolated VRFs/VNIs)
  const baseHyperscaleRecords = useMemo(
    () => buildHyperscaleFirewallFleet(firewalls, 15000, INITIAL_TENANTS),
    [firewalls]
  );

  const coreOnlyRecords = useMemo(
    () => buildHyperscaleFirewallFleet(firewalls, 0, INITIAL_TENANTS),
    [firewalls]
  );

  const allFleetRecords = useMemo(
    () => (isHyperscaleMode ? [...baseHyperscaleRecords, ...customTenantRecords] : coreOnlyRecords),
    [isHyperscaleMode, baseHyperscaleRecords, customTenantRecords, coreOnlyRecords]
  );

  const getSyncMeta = useCallback(
    (rec: HyperscaleFirewallRecord) => {
      const explicit = nodeSyncStates[rec.id];
      if (explicit) {
        if (explicit.state === 'drift') {
          const tenantStamp = syncedTenantTimestamps['ALL'] || syncedTenantTimestamps[rec.tenantId];
          if (tenantStamp) {
            return {
              state: 'synced' as RuleSyncStatus,
              lastSyncedAt: tenantStamp,
              latencyMs: explicit.latencyMs,
            };
          }
        }
        return explicit;
      }

      const tenantStamp = syncedTenantTimestamps['ALL'] || syncedTenantTimestamps[rec.tenantId];
      if (tenantStamp) {
        return {
          state: 'synced' as RuleSyncStatus,
          lastSyncedAt: tenantStamp,
          latencyMs: Math.max(1, Math.round(rec.latencyMs * 2.1)),
        };
      }

      return {
        state: rec.initialSyncState,
        lastSyncedAt: rec.initialSyncState === 'drift' ? '14m ago' : 'Just synced',
        latencyMs: Math.max(1, Math.round(rec.latencyMs * 2.1)),
      };
    },
    [nodeSyncStates, syncedTenantTimestamps]
  );

  // Per-Tenant Multi-Tenancy Aggregations (single O(N) pass)
  const tenantAggregates = useMemo<TenantAggregate[]>(() => {
    const map = new Map<string, TenantAggregate>();
    tenants.forEach((tenant) => {
      map.set(tenant.id, {
        tenant,
        total: 0,
        enforcing: 0,
        degraded: 0,
        drift: 0,
        throughputGbps: 0,
      });
    });

    for (let i = 0; i < allFleetRecords.length; i++) {
      const rec = allFleetRecords[i];
      const bucket = map.get(rec.tenantId);
      if (!bucket) continue;
      bucket.total += 1;
      if (rec.status === 'enforcing') bucket.enforcing += 1;
      if (rec.status === 'degraded') bucket.degraded += 1;
      if (getSyncMeta(rec).state === 'drift') bucket.drift += 1;
      bucket.throughputGbps += rec.throughputMbps / 1000;
    }

    return Array.from(map.values());
  }, [allFleetRecords, tenants, getSyncMeta]);

  const tenantScopedRecords = useMemo(() => {
    if (selectedTenantId === 'ALL') return allFleetRecords;
    return allFleetRecords.filter((rec) => rec.tenantId === selectedTenantId);
  }, [allFleetRecords, selectedTenantId]);

  // Scoped KPIs & 6-Region Sharding Summary (single O(N) pass)
  const {
    enforcingCount,
    degradedCount,
    driftCount,
    aggregateBlockedToday,
    aggregateThroughputTbps,
    regionAggregates,
  } = useMemo(() => {
    let enforcing = 0;
    let degraded = 0;
    let drift = 0;
    let blockedTotal = 0;
    let throughputMbpsTotal = 0;

    const regMap = new Map<FleetRegionId, FleetRegionAggregate>();
    FLEET_REGIONS.forEach((r) => {
      regMap.set(r.id, {
        region: r.id,
        label: r.label,
        total: 0,
        enforcing: 0,
        degraded: 0,
        drift: 0,
      });
    });

    for (let i = 0; i < tenantScopedRecords.length; i++) {
      const rec = tenantScopedRecords[i];
      const syncState = getSyncMeta(rec).state;
      if (rec.status === 'enforcing') enforcing += 1;
      if (rec.status === 'degraded') degraded += 1;
      if (syncState === 'drift') drift += 1;
      blockedTotal += rec.blockedToday;
      throughputMbpsTotal += rec.throughputMbps;

      const reg = regMap.get(rec.region);
      if (reg) {
        reg.total += 1;
        if (rec.status === 'enforcing') reg.enforcing += 1;
        if (rec.status === 'degraded') reg.degraded += 1;
        if (syncState === 'drift') reg.drift += 1;
      }
    }

    return {
      enforcingCount: enforcing,
      degradedCount: degraded,
      driftCount: drift,
      aggregateBlockedToday: blockedTotal,
      aggregateThroughputTbps: throughputMbpsTotal / 1_000_000,
      regionAggregates: Array.from(regMap.values()),
    };
  }, [tenantScopedRecords, getSyncMeta]);

  const deferredSearchTerm = useDeferredValue(searchTerm);

  const filteredRecords = useMemo(() => {
    const query = deferredSearchTerm.trim().toLowerCase();
    return tenantScopedRecords.filter((rec) => {
      if (selectedRegion !== 'ALL' && rec.region !== selectedRegion) return false;
      if (healthFilter === 'degraded' && rec.status !== 'degraded') return false;
      if (healthFilter === 'enforcing' && rec.status !== 'enforcing') return false;
      if (healthFilter === 'drift' && getSyncMeta(rec).state !== 'drift') return false;

      if (filterType !== 'all') {
        if (filterType === 'sovereign_eu') {
          if (
            rec.type !== 'stormshield_sns' &&
            rec.type !== 'opnsense' &&
            rec.type !== 'cilium_tetragon'
          ) {
            return false;
          }
        } else if (filterType === 'nsx_sdn') {
          if (rec.type !== 'vmware_nsxt' && rec.type !== 'vmware_nsx_advanced') {
            return false;
          }
        } else if (filterType === 'commercial') {
          if (
            rec.type !== 'palo_alto' &&
            rec.type !== 'fortinet' &&
            rec.type !== 'cisco_firepower' &&
            rec.type !== 'checkpoint_quantum'
          ) {
            return false;
          }
        } else if (rec.type !== filterType) {
          return false;
        }
      }

      if (query && !rec.searchIndex.includes(query)) return false;
      return true;
    });
  }, [tenantScopedRecords, selectedRegion, healthFilter, filterType, deferredSearchTerm, getSyncMeta]);

  const activeRecord = useMemo(() => {
    if (selectedFwId) {
      const scopedExact = tenantScopedRecords.find((r) => r.id === selectedFwId);
      if (scopedExact) return scopedExact;
    }
    return filteredRecords[0] || tenantScopedRecords[0] || allFleetRecords[0];
  }, [tenantScopedRecords, filteredRecords, allFleetRecords, selectedFwId]);

  const activeFw = useMemo<FirewallNode>(() => {
    if (activeRecord?.isCoreNode) {
      const coreMatch = firewalls.find((f) => f.id === activeRecord.id);
      if (coreMatch) return coreMatch;
    }
    if (activeRecord) {
      const hydrated = hydrateHyperscaleNode(activeRecord);
      const override = hyperscaleTableOverrides[activeRecord.id];
      if (!override) return hydrated;
      return {
        ...hydrated,
        activeDynamicTables: hydrated.activeDynamicTables.map((tbl) => {
          const added = override.added[tbl.tableName] || [];
          const removed = new Set(override.removed[tbl.tableName] || []);
          const mergedSamples = [...added, ...tbl.sampleEntries].filter((ip) => !removed.has(ip));
          return {
            ...tbl,
            entryCount: Math.max(0, tbl.entryCount + added.length - removed.size),
            sampleEntries: mergedSamples,
          };
        }),
      };
    }
    return firewalls[0];
  }, [activeRecord, firewalls, hyperscaleTableOverrides]);

  const handleInjectActiveNodeIp = useCallback(
    (fwId: string, tableName: string, ip: string) => {
      const trimmed = ip.trim();
      if (!trimmed) return;
      const targetZone: PolicySecurityZone =
        cardSecurityZoneFilter === 'ALL' ? 'IT_CAMPUS' : cardSecurityZoneFilter;
      const pdp = evaluateAndLogAccess('firewall:kernel_block', {
        resourceType: 'firewall',
        resourceId: fwId,
        tenantId: selectedTenantId === 'ALL' ? 'TENANT-EU-BANK-01' : selectedTenantId,
        securityZone: targetZone,
        classification: targetZone === 'OT_SUBNETS' ? 'SECRET' : 'CONFIDENTIAL',
        criticality: targetZone === 'OT_SUBNETS' ? 'TIER0_CRITICAL' : 'HIGH',
      });
      if (pdp.decision === 'DENY') {
        setRbacDenialBanner({
          action: 'firewall:kernel_block',
          policyId: pdp.matchedDenyPolicies[0] || 'RBAC-DENY',
          reason: pdp.reason,
        });
        return;
      }
      setRbacDenialBanner(null);

      if (firewalls.some((f) => f.id === fwId)) {
        onInjectIpToTable(fwId, tableName, trimmed);
      } else {
        setHyperscaleTableOverrides((prev) => {
          const cur = prev[fwId] ?? { added: {}, removed: {} };
          const prevAdded = cur.added[tableName] ?? [];
          const prevRemoved = (cur.removed[tableName] ?? []).filter((entry) => entry !== trimmed);
          if (prevAdded.includes(trimmed)) return prev;
          return {
            ...prev,
            [fwId]: {
              added: { ...cur.added, [tableName]: [trimmed, ...prevAdded] },
              removed: { ...cur.removed, [tableName]: prevRemoved },
            },
          };
        });
      }
      triggerNodeRuleSync(fwId);
    },
    [
      cardSecurityZoneFilter,
      evaluateAndLogAccess,
      firewalls,
      onInjectIpToTable,
      selectedTenantId,
      triggerNodeRuleSync,
    ]
  );

  const quarantinedIps = useMemo(() => {
    const set = new Set<string>(localQuarantinedIps);
    globalDenyList.forEach((entry) => {
      if (entry.indicator) set.add(entry.indicator);
    });
    return set;
  }, [globalDenyList, localQuarantinedIps]);

  const handleQuarantinePolicyIp = useCallback(
    (ip: string, ruleId: string, ruleName: string, targetFwId?: string) => {
      const trimmed = ip.trim();
      if (!trimmed) return;
      const fwId = targetFwId || activeFw?.id || firewalls[0]?.id || 'fw-core';
      const fwName = activeFw?.name || fwId;
      const targetTable = activeFw?.activeDynamicTables?.[0]?.tableName || '<bruteforce>';

      setLocalQuarantinedIps((prev) => (prev.includes(trimmed) ? prev : [trimmed, ...prev]));

      if (onQuarantineToGlobalDenyList) {
        onQuarantineToGlobalDenyList({
          indicator: trimmed,
          type: 'IPv4',
          severity: 'critical',
          reason: `Immediate Policy Row Quarantine (${ruleId}: ${ruleName}) on ${fwName}`,
        });
      }

      if (!firewalls.some((f) => f.id === fwId)) {
        handleInjectActiveNodeIp(fwId, targetTable, trimmed);
      } else if (!onQuarantineToGlobalDenyList) {
        onInjectIpToTable(fwId, targetTable, trimmed);
      }

      triggerNodeRuleSync(fwId);
      setCliOutput(
        `# Immediate Source IP Quarantine -> Global Deny List (${fwName})\n` +
          `aegiscore-cli deny-list add --ip ${trimmed} --policy "${ruleId}" --severity critical\n` +
          `pfctl -t ${targetTable} -T add ${trimmed}\n` +
          `[OK] ${trimmed} quarantined globally & pushed to perimeter block tables (audit logged)`
      );
    },
    [
      activeFw,
      firewalls,
      handleInjectActiveNodeIp,
      onInjectIpToTable,
      onQuarantineToGlobalDenyList,
      triggerNodeRuleSync,
    ]
  );

  const handleReleaseQuarantinedIp = useCallback(
    (ip: string, ruleId: string, targetFwId?: string) => {
      const trimmed = ip.trim();
      if (!trimmed) return;
      const fwId = targetFwId || activeFw?.id || firewalls[0]?.id || 'fw-core';
      const fwName = activeFw?.name || fwId;
      const targetTable = activeFw?.activeDynamicTables?.[0]?.tableName || '<bruteforce>';

      setLocalQuarantinedIps((prev) => prev.filter((item) => item !== trimmed));
      onRemoveFromGlobalDenyList?.(trimmed);
      triggerNodeRuleSync(fwId);
      setCliOutput(
        `# Release Quarantined Source IP from Global Deny List (${fwName})\n` +
          `aegiscore-cli deny-list remove --ip ${trimmed} --policy "${ruleId}"\n` +
          `pfctl -t ${targetTable} -T delete ${trimmed}\n` +
          `[OK] ${trimmed} removed from Global Deny List & synchronized across perimeter tables`
      );
    },
    [activeFw, firewalls, onRemoveFromGlobalDenyList, triggerNodeRuleSync]
  );

  const handleSocVolumetricAlert = useCallback(
    (payload: SocVolumetricAlertPayload) => {
      onDispatchSocVolumetricAlert?.(payload);
      setCliOutput(
        `# Automated SOC Volumetric Threshold Escalation (${payload.alertId})\n` +
          `aegiscore-soc notify --severity critical --node "${payload.nodeName}" --rule "${payload.ruleCode}" \\\n` +
          `  --observed ${payload.observedHitsPerHour}/h --limit ${payload.thresholdHitsPerHour}/h --sigma ${payload.sigmaTolerance.toFixed(1)} --src-ip ${payload.sourceIp}\n` +
          `[202 ACCEPTED] Delivered to ${payload.channel} at ${payload.dispatchedAtUtc}`
      );
    },
    [onDispatchSocVolumetricAlert]
  );

  const handleRemoveActiveNodeIp = useCallback(
    (fwId: string, tableName: string, ip: string) => {
      const targetZone: PolicySecurityZone =
        cardSecurityZoneFilter === 'ALL' ? 'IT_CAMPUS' : cardSecurityZoneFilter;
      const pdp = evaluateAndLogAccess('firewall:mutate_rules', {
        resourceType: 'firewall',
        resourceId: fwId,
        tenantId: selectedTenantId === 'ALL' ? 'TENANT-EU-BANK-01' : selectedTenantId,
        securityZone: targetZone,
        classification: targetZone === 'OT_SUBNETS' ? 'SECRET' : 'CONFIDENTIAL',
        criticality: targetZone === 'OT_SUBNETS' ? 'TIER0_CRITICAL' : 'HIGH',
      });
      if (pdp.decision === 'DENY') {
        setRbacDenialBanner({
          action: 'firewall:mutate_rules',
          policyId: pdp.matchedDenyPolicies[0] || 'RBAC-DENY',
          reason: pdp.reason,
        });
        return;
      }
      setRbacDenialBanner(null);

      if (firewalls.some((f) => f.id === fwId)) {
        onRemoveIpFromTable(fwId, tableName, ip);
      } else {
        setHyperscaleTableOverrides((prev) => {
          const cur = prev[fwId] ?? { added: {}, removed: {} };
          const prevAdded = (cur.added[tableName] ?? []).filter((entry) => entry !== ip);
          const prevRemoved = cur.removed[tableName] ?? [];
          return {
            ...prev,
            [fwId]: {
              added: { ...cur.added, [tableName]: prevAdded },
              removed: {
                ...cur.removed,
                [tableName]: prevRemoved.includes(ip) ? prevRemoved : [...prevRemoved, ip],
              },
            },
          };
        });
      }
      triggerNodeRuleSync(fwId);
    },
    [
      cardSecurityZoneFilter,
      evaluateAndLogAccess,
      firewalls,
      onRemoveIpFromTable,
      selectedTenantId,
      triggerNodeRuleSync,
    ]
  );

  const startCanaryRollout = useCallback(() => {
    const pdp = evaluateAndLogAccess('firewall:mutate_rules', {
      resourceType: 'firewall',
      tenantId: selectedTenantId === 'ALL' ? 'ALL' : selectedTenantId,
      securityZone: 'GLOBAL',
      classification: 'CONFIDENTIAL',
      criticality: 'HIGH',
    });
    if (pdp.decision === 'DENY') {
      setRbacDenialBanner({
        action: 'firewall:mutate_rules',
        policyId: pdp.matchedDenyPolicies[0] || 'RBAC-DENY',
        reason: pdp.reason,
      });
      return;
    }
    setRbacDenialBanner(null);

    rolloutTimersRef.current.forEach((id) => window.clearTimeout(id));
    rolloutTimersRef.current = [];

    const scopeTenant =
      selectedTenantId === 'ALL'
        ? null
        : tenants.find((t) => t.id === selectedTenantId) ?? null;
    const scopeLabel = scopeTenant
      ? `${scopeTenant.shortCode} · ${scopeTenant.vrfId}`
      : 'All Tenants (Global MSSP)';
    const targetCount = tenantScopedRecords.length;

    const waves: Array<{
      delayMs: number;
      phase: CanaryRolloutState['phase'];
      pct: number;
      label: string;
    }> = [
      { delayMs: 0, phase: 'wave1_canary', pct: 1, label: 'Wave 1 · 1% Canary Health Gate' },
      { delayMs: 680, phase: 'wave2_early', pct: 10, label: 'Wave 2 · 10% Early Adopters (Zero-Drop Verified)' },
      { delayMs: 1420, phase: 'wave3_regional', pct: 45, label: 'Wave 3 · 45% Regional Shard Replication' },
      { delayMs: 2220, phase: 'wave4_global', pct: 92, label: 'Wave 4 · 100% Fleet Convergence' },
    ];

    waves.forEach((w) => {
      const tid = window.setTimeout(() => {
        setRolloutState({
          phase: w.phase,
          progressPct: w.pct,
          syncedNodesCount: Math.max(1, Math.round((targetCount * w.pct) / 100)),
          targetNodesCount: targetCount,
          activeWaveLabel: w.label,
          tenantScopeLabel: scopeLabel,
        });
      }, w.delayMs);
      rolloutTimersRef.current.push(tid);
    });

    const doneTid = window.setTimeout(() => {
      const utcStamp = new Date().toISOString().slice(11, 19) + 'Z';
      setSyncedTenantTimestamps((prev) => ({
        ...prev,
        [selectedTenantId]: utcStamp,
      }));
      setRolloutState({
        phase: 'completed',
        progressPct: 100,
        syncedNodesCount: targetCount,
        targetNodesCount: targetCount,
        activeWaveLabel: `Converged at ${utcStamp} (0 Packet Drops)`,
        tenantScopeLabel: scopeLabel,
      });
      triggerNsxAndAviSync();
      setCliOutput(
        `[HYPERSCALE 4-WAVE CANARY ROLLOUT COMPLETE · ${utcStamp}]\n` +
          `Tenant Scope: ${scopeLabel}${scopeTenant ? ` (VXLAN VNI ${scopeTenant.vni} · ${scopeTenant.spiffeTrustDomain})` : ''}\n` +
          `Converged Nodes: ${targetCount.toLocaleString()} firewalls (Wave 1 1% -> Wave 2 10% -> Wave 3 45% -> Wave 4 100%)\n` +
          `Policy Drift Remaining: 0 nodes · Cross-Tenant VRF Isolation: VERIFIED (Strict EVPN Route-Target Enforcement)`
      );
      rolloutTimersRef.current = [];
    }, 3000);
    rolloutTimersRef.current.push(doneTid);
  }, [evaluateAndLogAccess, selectedTenantId, tenants, tenantScopedRecords.length, triggerNsxAndAviSync]);

  const haltCanaryRollout = useCallback(() => {
    rolloutTimersRef.current.forEach((id) => window.clearTimeout(id));
    rolloutTimersRef.current = [];
    setRolloutState((prev) => ({
      ...prev,
      phase: 'halted',
      activeWaveLabel: 'Emergency Halt — Circuit Breaker Engaged (Remaining Waves Paused)',
    }));
    setCliOutput(
      `[CANARY CIRCUIT BREAKER ENGAGED · ${new Date().toISOString().slice(11, 19)}Z]\n` +
        `Remaining rollout waves halted immediately. Already-converged shard nodes remain pinned to last signed policy bundle.`
    );
  }, []);

  const handleProvisionTenant = useCallback(
    (newTenant: TenantDefinition, initialNodeCount: number) => {
      const newNodes = buildNodesForProvisionedTenant(
        newTenant,
        initialNodeCount,
        15000 + customTenantRecords.length
      );
      setTenants((prev) => [...prev, newTenant]);
      setCustomTenantRecords((prev) => [...prev, ...newNodes]);
      setIsHyperscaleMode(true);
      setSelectedTenantId(newTenant.id);
      setSelectedRegion('ALL');
      setHealthFilter('all');
      setFilterType('all');
      if (newNodes[0]) {
        onSelectFw(newNodes[0].id);
      }
      setCliOutput(
        `[MULTI-TENANT SHARD PROVISIONED · ${new Date().toISOString().slice(11, 19)}Z]\n` +
          `Tenant: ${newTenant.name} (${newTenant.shortCode})\n` +
          `Isolation Boundary: ${newTenant.vrfId} · VXLAN VNI ${newTenant.vni} · ${newTenant.spiffeTrustDomain}\n` +
          `Compliance Profile: ${newTenant.complianceRegime}\n` +
          `Deployed Nodes: ${initialNodeCount.toLocaleString()} Zero-Trust Firewalls online & enforcing across 6 regions.`
      );
    },
    [customTenantRecords.length, onSelectFw]
  );

  const handleExportFleetDriftCsv = useCallback(() => {
    const driftSubset = filteredRecords.filter(
      (r) => getSyncMeta(r).state === 'drift' || r.status === 'degraded'
    );
    const exportRows = driftSubset.length > 0 ? driftSubset : filteredRecords;
    const csvCell = (val: string | number) => {
      const raw = String(val ?? '');
      const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
      return `"${safe.replace(/"/g, '""')}"`;
    };
    const header = [
      'Node ID',
      'Firewall Name',
      'Tenant Code',
      'Tenant Name',
      'VRF ID',
      'VXLAN VNI',
      'Region',
      'Security Zone',
      'Platform',
      'OS Version',
      'IP Address',
      'Status',
      'Rule Sync State',
      'CPU %',
      'Blocked Pkts Today',
    ];
    const lines = [
      header.map(csvCell).join(','),
      ...exportRows.map((rec) =>
        [
          rec.id,
          rec.name,
          rec.tenantShortCode,
          rec.tenantName,
          rec.vrfId,
          rec.vni,
          rec.region,
          rec.securityZone,
          rec.type,
          rec.osVersion,
          rec.ip,
          rec.status,
          getSyncMeta(rec).state,
          rec.cpuUsage,
          rec.blockedToday,
        ]
          .map(csvCell)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const tenantTag =
      selectedTenantId === 'ALL'
        ? 'all-tenants'
        : (tenants.find((t) => t.id === selectedTenantId)?.shortCode || 'tenant').toLowerCase();
    a.href = url;
    a.download = `aegiscore-fleet-${tenantTag}-${exportRows.length}-nodes.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }, [filteredRecords, getSyncMeta, selectedTenantId, tenants]);

  const activeNodeEffectiveSyncStates = useMemo(() => {
    if (!activeRecord) return nodeSyncStates;
    return {
      ...nodeSyncStates,
      [activeRecord.id]: getSyncMeta(activeRecord),
    };
  }, [activeRecord, nodeSyncStates, getSyncMeta]);

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleToggleRule = (id: string) => {
    setAdaptiveRules(prev => prev.map(r => r.id === id ? { ...r, isEnabled: !r.isEnabled } : r));
  };

  const handleDeleteRule = (id: string) => {
    setAdaptiveRules(prev => prev.filter(r => r.id !== id));
  };

  const handleSimulateSpike = (sensorId: string, score: number) => {
    setSimulatedScoreSpikes(prev => ({
      ...prev,
      [sensorId]: score
    }));
  };

  const handleResetSpikes = () => {
    setSimulatedScoreSpikes({});
  };

  const handleCreateRule = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRuleName.trim()) return;

    const fw = firewalls.find(f => f.id === newAssociatedFw) || firewalls[0];
    let snippet = '';
    if (fw.type === 'openbsd_pf') {
      snippet = `table <bruteforce> persist { $BREACH_IP }\nblock in quick on em0 from <bruteforce> to any`;
    } else if (fw.type === 'freebsd_ipfw') {
      snippet = `ipfw table 1 add $BREACH_IP/32 0\nipfw add 50 deny all from table(1) to any in`;
    } else if (fw.type === 'linux_nftables') {
      snippet = `nft add element inet filter c2_blacklist { $BREACH_IP }\nbpftool map update id 14 key ... value drop`;
    } else if (fw.type === 'stormshield_sns') {
      snippet = `CONFIG OBJECT HOST NEW name="Aegis_Breach" ip="$BREACH_IP"\nCONFIG FILTER RULE INSERT index=10 state=on action=block log=all srctarget="Aegis_Breach" dsttarget=any\nCONFIG FILTER ACTIVATE`;
    } else if (fw.type === 'opnsense') {
      snippet = `POST /api/firewall/alias_util/add/AegisCore_Blocklist_API {"address":"$BREACH_IP"}\n# pfctl -t AegisCore_Blocklist_API -T add $BREACH_IP`;
    } else if (fw.type === 'checkpoint_quantum') {
      snippet = `fw sam -s localhost -t 3600 -i src $BREACH_IP -J drop -l`;
    } else if (fw.type === 'cilium_tetragon') {
      snippet = `apiVersion: cilium.io/v2\nkind: CiliumClusterwideNetworkPolicy\nspec:\n  egressDeny: [{ toCIDR: ["$BREACH_IP/32"] }]`;
    } else if (fw.type === 'vmware_nsxt') {
      snippet = `PATCH /policy/api/v1/infra/domains/default/groups/AegisCore_Quarantine_Tags\n{"expression":[{"resource_type":"IPAddressExpression","ip_addresses":["$BREACH_IP"]}]} # DFW Emergency DROP`;
    } else if (fw.type === 'vmware_nsx_advanced') {
      snippet = `POST /policy/api/v1/infra/domains/default/intrusion-service-policies/aegis-atp-prevent\n{"action":"DETECT_PREVENT","source_ip":"$BREACH_IP","waf_profile":"OWASP-CRS-4.0"}`;
    } else {
      snippet = `set address-group DAG-Quarantine-AI member $BREACH_IP\ncommit`;
    }

    const newRule: AdaptiveFirewallRule = {
      id: `ARL-${String(adaptiveRules.length + 1).padStart(3, '0')}`,
      name: newRuleName,
      conditionMetric: newMetric,
      conditionOperator: newOperator,
      thresholdValue: newMetric === 'quarantineStatus' ? String(newThreshold) : Number(newThreshold),
      targetSensorHostname: newTargetSensor,
      associatedFirewallId: newAssociatedFw,
      firewallZone: newZone,
      restrictiveAction: newAction,
      generatedRuleSnippet: snippet,
      isEnabled: true,
      isTriggered: false,
      lastEvaluatedTime: 'Just created',
    };

    setAdaptiveRules(prev => [newRule, ...prev]);
    setIsCreateModalOpen(false);
    setNewRuleName('');
  };

  const handleApplyBreachToFirewall = (rule: AdaptiveFirewallRule) => {
    if (!rule.breachingHostDetails) return;
    const targetFwId = rule.associatedFirewallId === 'ALL_FLEET' ? 'fw-openbsd-01' : rule.associatedFirewallId;
    const targetFw = firewalls.find(f => f.id === targetFwId) || firewalls[0];
    const targetTable = targetFw.activeDynamicTables[0]?.tableName || '<bruteforce>';
    onInjectIpToTable(targetFw.id, targetTable, rule.breachingHostDetails.ip);
    triggerNodeRuleSync(targetFw.id);
    setCliOutput(
      `[ADAPTIVE ENFORCEMENT] Host ${rule.breachingHostDetails.hostname} (${rule.breachingHostDetails.ip}) dynamically injected into ${targetFw.name} table ${targetTable} for zone ${rule.firewallZone}.`
    );
  };

  const handleSimulateCli = (fw: FirewallNode) => {
    if (fw.type === 'openbsd_pf') {
      setCliOutput(`# pfctl -t bruteforce -T show\n198.51.100.187\n203.0.113.88\n192.0.2.71\n\n# pfctl -si\nStatus: Enabled for 142 days 18:41:20           Debug: Urgent\nHostid: 0x9a8f21bc\nState Table                          Total             Rate\n  current entries                     4912                 \n  searches                       142091822         1140.2/s\n  inserts                          8910401           71.4/s\n  removals                         8905489           71.3/s\nCounters\n  match                           92019401          738.9/s\n  bad-offset                             0            0.0/s\n  fragment                               0            0.0/s\n  short                                  0            0.0/s\n  normalize                              0            0.0/s\n  memory                                 0            0.0/s\n  bad-state                              0            0.0/s\n  state-mismatch                        12            0.0/s\n  state-insert-failures                  0            0.0/s\n  overflow                               0            0.0/s\n  no-route                               0            0.0/s`);
    } else if (fw.type === 'freebsd_ipfw') {
      setCliOutput(`# ipfw show\n00010 1489012 890141920 check-state\n00020  412091   49102810 allow ip from any to any via lo0\n00050   19820    1284910 deny all from table(1) to any in\n00100   84102   94102410 pipe 1 ip from table(2) to any in\n00200 4891020 3891029410 allow tcp from any to 10.10.10.0/24 443 in setup keep-state\n\n# ipfw table 1 list\n198.51.100.187/32 0\n198.51.100.210/32 0\n45.154.255.8/32 0`);
    } else if (fw.type === 'linux_nftables') {
      setCliOutput(`# nft list ruleset | head -n 25\ntable inet filter {\n  set c2_blacklist {\n    type ipv4_addr\n    flags dynamic, timeout\n    elements = { 103.151.125.9, 185.220.101.5, 198.51.100.187 timeout 23h59m }\n  }\n  chain ingress_xdp {\n    type filter hook ingress device enp3s0f0np0 priority -500; policy accept;\n    ip saddr @c2_blacklist drop\n  }\n}\n# bpftool prog show name xdp_drop_func\n42: xdp  name xdp_drop_func  tag 9b8c049d102e  gpl\n\tloaded_at 2026-10-10T08:12:00-0800  uid 0\n\txlated 288B  jited 184B  memlock 4096B  map_ids 14,15`);
    } else if (fw.type === 'stormshield_sns') {
      setCliOutput(`# Stormshield SNS 4.8.3 LTSB (ANSSI Qualification Standard · SMC Connected)\nSNS> MONITOR BLACKLIST LIST\n198.51.100.187   ttl=3512s   reason="AegisCore SOAR Dynamic Quarantine"\n185.220.101.5    ttl=3490s   reason="ANSSI CERT-FR IOC Sync"\n91.240.118.172   ttl=2980s   reason="OT Modbus Write Violation"\n\nSNS> CONFIG PROTOCOL MODBUS PROFILE index=01\nReadOnly=1  MaxCoilWrite=0  Status=ENFORCING (LPM OIV Baseline)`);
    } else if (fw.type === 'opnsense') {
      setCliOutput(`# OPNsense 25.1 Business — pfctl & REST Alias Status\n$ pfctl -t AegisCore_Blocklist_API -T show\n   198.51.100.187\n   203.0.113.88\n   45.154.255.8\n# Suricata Inline IPS: ACTIVE (0.00% dropped telemetry, 27,840 blocked)`);
    } else if (fw.type === 'checkpoint_quantum') {
      setCliOutput(`[Expert@${fw.name}:0]# fw sam_policy get\nSAM Rule #1: DROP src=198.51.100.187 timeout=3600s log=YES originator=AegisCore-SOAR\nSAM Rule #2: DROP src=185.190.141.2  timeout=3600s log=YES originator=AegisCore-SOAR\n[Expert@${fw.name}:0]# cpstat fw -f policy\nPolicy Name: Quantum-Financial-Clearing-Strict (Installed, Enforcing)`);
    } else if (fw.type === 'cilium_tetragon') {
      setCliOutput(`$ cilium status --brief\nOK · eBPF Datapath: Native · WireGuard PQC: Enabled · Hubble Relay: Connected\n$ hubble observe --verdict DROPPED --last 3\nDEC 02 09:12:04 UTC  10.42.10.24 -> 198.51.100.187:443  DROPPED (Policy denied by CiliumClusterwideNetworkPolicy/aegis-soar-egress-quarantine)\nDEC 02 09:11:51 UTC  10.42.10.19 -> 185.220.101.5:8443  DROPPED (Policy denied by CiliumClusterwideNetworkPolicy/aegis-soar-egress-quarantine)`);
    } else if (fw.type === 'vmware_nsxt') {
      setCliOutput(`nsxt-edge01> get logical-router\nUUID                                  VRF  LR-ID  Name              Type\n8f2a9c40-e1b2-4b02-9a10-aegiscore01   1    2      T0-GW-Prod-ECMP   SERVICE_ROUTER_TIER0\n4c91d201-7a3e-4e11-8c22-aegiscore02   2    4      T1-GW-K8s-Vault   DISTRIBUTED_ROUTER_TIER1\n\nnsxt-edge01> get dfw-rules | head -n 5\nRule 1001 [Emergency]  SRC: AegisCore_Quarantine_Tags  DST: ANY  ACTION: DROP  HITS: 94,210\nRule 1042 [App-Tier]   SRC: App-K8s-Workloads          DST: Core-DB-Vault:5432  ACTION: REJECT  LOG: ON`);
    } else if (fw.type === 'vmware_nsx_advanced') {
      setCliOutput(`nsx-atp-alb-edge01> get ids-profile status\nNSX Advanced Threat Prevention (ATP 4.2): ACTIVE · Mode: DETECT & PREVENT · Signatures: 4,820\nLast Prevented: SID-2051904 (PostgreSQL Dump Exfil Staging) src=10.80.14.9 -> dst=10.120.4.10:5432\n\n[admin:avi-ctrl]: > show virtualservice aegis-waf-vs01 detail\nOper State: UP · WAF Policy: OWASP-CRS-4.0-Positive · GraphQL Max Depth: 6 · Blocked 24h: 138,640`);
    } else {
      setCliOutput(`admin@${fw.name}> show running security-policy rule Block-Malicious-AI-DAG\n"Block-Malicious-AI-DAG" {\n  from untrust;\n  source DAG-Quarantine-AI;\n  to any;\n  destination any;\n  service any;\n  action deny;\n  profile-setting Strict-Threat-Inspection;\n}\nDAG Members:\n  198.51.100.187 (AutoBlock-AI)\n  185.190.141.2 (AutoBlock-AI)`);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header and Controls */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <Shield className="w-5 h-5 text-cyan-400" />
            Multi-OS & Commercial Firewall Fleet Management
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Orchestrating OpenBSD PF, FreeBSD IPFW/dummynet, Linux nftables/eBPF, VMware NSX-T / NSX Advanced, and Palo Alto / Fortinet / Cisco
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* View Mode Switcher */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-0.5 flex items-center">
            <button
              type="button"
              onClick={() => setViewMode('nodes')}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors ${
                viewMode === 'nodes'
                  ? 'bg-slate-800 text-cyan-400 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Fleet Nodes &amp; Tables
            </button>
            <button
              type="button"
              onClick={() => setViewMode('nsx')}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors flex items-center gap-1.5 ${
                viewMode === 'nsx'
                  ? 'bg-slate-800 text-purple-300 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Network className="w-3.5 h-3.5 text-purple-400" />
              <span>NSX-T &amp; NSX Advanced</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('asn_geofencing')}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
                viewMode === 'asn_geofencing'
                  ? 'bg-slate-800 text-rose-300 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Globe className="w-3.5 h-3.5 text-rose-400" />
              <span>{t.asnGeofencing.tabLabel}</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('oss_ebpf_bsd')}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
                viewMode === 'oss_ebpf_bsd'
                  ? 'bg-slate-800 text-emerald-300 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Cpu className="w-3.5 h-3.5 text-emerald-400" />
              <span>{t.ebpfBsdHub.tabLabel}</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('bsd_2026_templates')}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
                viewMode === 'bsd_2026_templates'
                  ? 'bg-slate-800 text-emerald-300 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Server className="w-3.5 h-3.5 text-emerald-400" />
              <span>OpenBSD 7.8 &amp; FreeBSD 15</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('adaptive')}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
                viewMode === 'adaptive'
                  ? 'bg-slate-800 text-cyan-400 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Zap className="w-3.5 h-3.5 text-amber-400" />
              <span>Adaptive Rule Logic</span>
              {triggeredCount > 0 && (
                <span className="text-[10px] font-mono text-rose-400">({triggeredCount})</span>
              )}
            </button>
          </div>

          <button
            type="button"
            onClick={onOpenRuleSynthesizer}
            className="px-3.5 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm transition-colors whitespace-nowrap"
          >
            AI Rule Synthesizer
          </button>
        </div>
      </div>

      {/* ACTIVE TEMPORARY UPSTREAM BGP ROUTE-MAP REJECTIONS (INITIATED VIA RPKI HIJACK ALERT DRAWER) */}
      {rpkiRouteMapRejections.length > 0 && (
        <div className="bg-slate-900 border border-red-700/70 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800">
            <div className="flex items-center gap-2 text-xs font-mono">
              <AlertOctagon className="w-4 h-4 text-red-400 shrink-0" />
              <span className="font-bold text-red-300 uppercase">
                Active Temporary Upstream BGP Route-Map Rejections ({rpkiRouteMapRejections.length})
              </span>
              <span className="text-slate-500">·</span>
              <span className="text-emerald-400">Auto-Injected from RPKI Hijack Monitor</span>
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              Enforced on Edge BGP Peers (Configurable TTL)
            </span>
          </div>

          <div className="space-y-2.5">
            {rpkiRouteMapRejections.map((rej) => (
              <div
                key={rej.alertId}
                className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                  <div className="flex flex-wrap items-center gap-2 tabular-nums">
                    <span className="text-red-400 font-bold">{rej.routeMapName}</span>
                    <span className="text-slate-100 font-semibold">{rej.prefix}</span>
                    <span className="text-amber-300">Origin AS{rej.originAsn}</span>
                    <span className="text-slate-400">via {rej.peeringPoint} ({rej.region})</span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="text-cyan-300">{rej.targetFirewallId}</span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="text-emerald-400">{rej.ttlHours}h TTL</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard?.writeText(rej.cliSnippet);
                        setCopiedKey(`rpki-${rej.alertId}`);
                        window.setTimeout(() => setCopiedKey(null), 1800);
                      }}
                      className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-cyan-300 flex items-center gap-1 cursor-pointer"
                    >
                      {copiedKey === `rpki-${rej.alertId}` ? (
                        <>
                          <Check className="w-3 h-3 text-emerald-400" />
                          Copied CLI
                        </>
                      ) : (
                        <>
                          <Copy className="w-3 h-3" />
                          Copy Route-Map
                        </>
                      )}
                    </button>
                    {onRemoveRpkiRouteMapRejection && (
                      <button
                        type="button"
                        onClick={() => onRemoveRpkiRouteMapRejection(rej.alertId)}
                        className="px-2 py-1 rounded bg-slate-900 hover:bg-red-950/70 border border-slate-700 hover:border-red-700 text-[11px] text-slate-300 hover:text-red-300 flex items-center gap-1 cursor-pointer"
                      >
                        <Trash2 className="w-3 h-3" />
                        Revoke TTL
                      </button>
                    )}
                  </div>
                </div>
                <pre className="p-2.5 rounded bg-slate-900 border border-slate-800/80 text-[11px] font-mono text-slate-300 overflow-x-auto leading-relaxed">
                  {rej.cliSnippet}
                </pre>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ADAPTIVE RULE LOGIC VIEW */}
      {viewMode === 'adaptive' ? (
        <div className="space-y-6">
          {/* Overview & Live EDR Correlation Banner */}
          <div className="bg-gradient-to-r from-slate-900 via-slate-900 to-cyan-950/40 border border-slate-800 rounded-xl p-5 shadow-sm">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <div className="p-1.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-400">
                    <Zap className="w-4 h-4" />
                  </div>
                  <h2 className="text-base font-bold text-slate-100">
                    Autonomous EDR-to-Firewall Adaptive Interlock
                  </h2>
                  <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
                    REAL-TIME CORRELATION
                  </span>
                </div>
                <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
                  Conditional firewall automation evaluates live host telemetry (eBPF syscalls, kernel audit anomaly scores, process floods).
                  When a host breaches predefined risk thresholds (e.g., <code className="text-cyan-300 font-mono">anomalyScore &gt; 50</code>),
                  AegisCore immediately synthesizes and injects restrictive enforcement rules into the target firewall zone.
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => setIsCreateModalOpen(true)}
                  className="px-3.5 py-2 text-xs font-bold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm flex items-center gap-1.5 transition-colors"
                >
                  <Plus className="w-4 h-4" />
                  <span>Define Adaptive Rule</span>
                </button>
              </div>
            </div>

            {/* Quick KPI stats & Simulation Bar */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mt-4 pt-4 border-t border-slate-800">
              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3">
                <div className="text-[11px] text-slate-400">Monitored EDR Endpoints</div>
                <div className="text-lg font-bold font-mono text-slate-100 mt-0.5">
                  {effectiveSensors.length} Nodes
                </div>
                <div className="text-[10px] text-slate-500 font-mono mt-0.5">Linux eBPF · FreeBSD · OpenBSD</div>
              </div>

              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3">
                <div className="text-[11px] text-slate-400">Configured Adaptive Rules</div>
                <div className="text-lg font-bold font-mono text-cyan-400 mt-0.5">
                  {evaluatedRules.length} Policies
                </div>
                <div className="text-[10px] text-slate-500 font-mono mt-0.5">
                  {evaluatedRules.filter(r => r.isEnabled).length} actively armed
                </div>
              </div>

              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3">
                <div className="text-[11px] text-slate-400">Triggered Enforcements</div>
                <div className={`text-lg font-bold font-mono mt-0.5 flex items-center gap-2 ${
                  triggeredCount > 0 ? 'text-red-400 animate-pulse' : 'text-emerald-400'
                }`}>
                  <span>{triggeredCount} Triggered</span>
                </div>
                <div className="text-[10px] text-slate-500 font-mono mt-0.5">
                  {triggeredCount > 0 ? 'Zone restrictions active' : 'All hosts within safe nominals'}
                </div>
              </div>

              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3">
                <div className="text-[11px] text-slate-400">Rule Evaluation Loop</div>
                <div className="text-lg font-bold font-mono text-emerald-400 mt-0.5 flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4" />
                  <span>Sub-Millisecond</span>
                </div>
                <div className="text-[10px] text-slate-500 font-mono mt-0.5">Zero-latency eBPF XDP hook</div>
              </div>
            </div>

            {/* Interactive Simulation Bar */}
            <div className="mt-4 pt-3 border-t border-slate-800/70 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs bg-slate-950/40 p-3 rounded-lg border">
              <div className="flex items-center gap-2">
                <Sliders className="w-4 h-4 text-cyan-400 shrink-0" />
                <div>
                  <span className="font-semibold text-slate-200">Interactive EDR Anomaly Spike Simulator:</span>
                  <span className="text-slate-400 ml-1.5 text-[11px]">
                    Simulate real-time host compromises to verify dynamic zone quarantine and firewall table injection.
                  </span>
                </div>
              </div>
              <div className="flex items-center gap-2 flex-wrap">
                {effectiveSensors.slice(0, 3).map(sensor => {
                  const isSpiked = sensor.anomalyScore > 50;
                  return (
                    <button
                      key={sensor.id}
                      type="button"
                      onClick={() => handleSimulateSpike(sensor.id, isSpiked ? 18 : 78)}
                      className={`px-2.5 py-1 text-[11px] font-mono rounded border transition-colors flex items-center gap-1.5 ${
                        isSpiked
                          ? 'bg-red-950/80 text-red-300 border-red-700 hover:bg-red-900'
                          : 'bg-slate-900 text-slate-300 border-slate-800 hover:border-slate-700'
                      }`}
                      title={`Toggle Anomaly Spike on ${sensor.hostname}`}
                    >
                      <Activity className={`w-3 h-3 ${isSpiked ? 'text-red-400 animate-spin' : 'text-slate-400'}`} />
                      <span>{sensor.hostname}: {sensor.anomalyScore}</span>
                      <span className="text-[9px] font-bold uppercase">{isSpiked ? 'Revert' : 'Spike >50'}</span>
                    </button>
                  );
                })}
                {Object.keys(simulatedScoreSpikes).length > 0 && (
                  <button
                    type="button"
                    onClick={handleResetSpikes}
                    className="px-2 py-1 text-[11px] font-mono rounded bg-slate-800 text-slate-300 hover:bg-slate-700 transition-colors"
                  >
                    Reset All
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Adaptive Rules List */}
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
                <span>Active Adaptive Policies</span>
                <span className="text-xs font-normal text-slate-400 font-mono">
                  ({evaluatedRules.length} registered)
                </span>
              </h3>
            </div>

            <div className="grid grid-cols-1 gap-4">
              {evaluatedRules.map(rule => {
                const fw = firewalls.find(f => f.id === rule.associatedFirewallId) || firewalls[0];
                const isTriggered = rule.isTriggered;

                return (
                  <div
                    key={rule.id}
                    className={`rounded-xl border transition-all ${
                      isTriggered
                        ? 'bg-red-950/20 border-red-500/60 shadow-lg shadow-red-950/30'
                        : rule.isEnabled
                          ? 'bg-slate-900/90 border-slate-800 hover:border-slate-700'
                          : 'bg-slate-950 border-slate-900 opacity-60'
                    }`}
                  >
                    <div className="p-4 sm:p-5 space-y-4">
                      {/* Top Row: Title, Badges, Toggle */}
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                        <div className="flex items-start sm:items-center gap-3">
                          <div className={`p-2 rounded-lg border ${
                            isTriggered
                              ? 'bg-red-950 text-red-400 border-red-800 animate-pulse'
                              : rule.isEnabled
                                ? 'bg-cyan-950/60 text-cyan-400 border-cyan-800'
                                : 'bg-slate-900 text-slate-500 border-slate-800'
                          }`}>
                            {isTriggered ? <AlertOctagon className="w-5 h-5" /> : <Shield className="w-5 h-5" />}
                          </div>

                          <div>
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="font-bold text-slate-100 text-sm">{rule.name}</span>
                              <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-400 border border-slate-700">
                                {rule.id}
                              </span>
                              {isTriggered ? (
                                <span
                                  key={`${rule.id}-triggered`}
                                  className="fw-sync-badge fw-sync-badge-enter inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-bold font-mono bg-red-950 text-red-300 border border-red-700"
                                >
                                  <AlertOctagon className="w-3 h-3 text-red-400" />
                                  TRIGGERED &amp; ENFORCING
                                </span>
                              ) : rule.isEnabled ? (
                                <span
                                  key={`${rule.id}-armed`}
                                  className="fw-sync-badge fw-sync-badge-synced inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-bold font-mono bg-emerald-950/60 text-emerald-300 border border-emerald-800"
                                >
                                  <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                                  ARMED &amp; SYNCED
                                </span>
                              ) : (
                                <span
                                  key={`${rule.id}-disabled`}
                                  className="fw-sync-badge fw-sync-badge-enter inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-mono bg-slate-900 text-slate-400 border border-slate-800"
                                >
                                  DISABLED
                                </span>
                              )}
                            </div>
                            <div className="text-xs text-slate-400 font-mono mt-0.5">
                              Firewall Target: <span className="text-slate-200">{fw.name} ({fw.type})</span> · Zone: <span className="text-cyan-400">{rule.firewallZone}</span>
                            </div>
                          </div>
                        </div>

                        {/* Controls */}
                        <div className="flex items-center gap-2 self-end sm:self-auto">
                          <button
                            type="button"
                            onClick={() => handleToggleRule(rule.id)}
                            className={`px-2.5 py-1 text-xs font-mono rounded-lg border transition-colors ${
                              rule.isEnabled
                                ? 'bg-cyan-950/40 text-cyan-300 border-cyan-800 hover:bg-cyan-900/50'
                                : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
                            }`}
                          >
                            {rule.isEnabled ? 'Arm Status: ON' : 'Arm Status: OFF'}
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDeleteRule(rule.id)}
                            className="p-1.5 text-slate-400 hover:text-red-400 bg-slate-900 border border-slate-800 rounded-lg transition-colors"
                            title="Delete adaptive rule"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>

                      {/* Breaching Host Alert Card if Triggered */}
                      {isTriggered && rule.breachingHostDetails && (
                        <div className="bg-red-950/40 border border-red-500/50 rounded-lg p-3 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                          <div className="flex items-center gap-2.5">
                            <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
                            <div>
                              <div className="font-bold text-red-200">
                                Real-Time Breach Detected: Host {rule.breachingHostDetails.hostname} ({rule.breachingHostDetails.ip})
                              </div>
                              <div className="text-slate-300 text-[11px] mt-0.5">
                                Observed <span className="font-mono text-amber-300">{rule.conditionMetric}: {rule.breachingHostDetails.observedValue}</span> breaches policy threshold ({rule.conditionOperator} {rule.thresholdValue}).
                              </div>
                            </div>
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            <button
                              type="button"
                              onClick={() => handleApplyBreachToFirewall(rule)}
                              className="px-3 py-1.5 bg-red-600 hover:bg-red-500 text-white font-bold rounded-lg shadow-sm transition-colors flex items-center gap-1.5 text-xs font-mono"
                            >
                              <Shield className="w-3.5 h-3.5" />
                              <span>Enforce Table Quarantine Now</span>
                            </button>
                          </div>
                        </div>
                      )}

                      {/* Rule Logic Details Grid */}
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs bg-slate-950/70 p-3 rounded-lg border border-slate-800/80 font-mono">
                        <div>
                          <span className="text-[10px] text-slate-500 block uppercase">Triggering EDR Condition</span>
                          <span className="font-semibold text-amber-300">
                            {rule.conditionMetric} {rule.conditionOperator} {rule.thresholdValue}
                          </span>
                          <span className="text-[10px] text-slate-400 block mt-0.5">
                            Host Scope: {rule.targetSensorHostname}
                          </span>
                        </div>

                        <div>
                          <span className="text-[10px] text-slate-500 block uppercase">Enforcement Action</span>
                          <span className="font-semibold text-cyan-300">
                            {rule.restrictiveAction.replace(/_/g, ' ')}
                          </span>
                          <span className="text-[10px] text-slate-400 block mt-0.5">
                            Target Zone: {rule.firewallZone}
                          </span>
                        </div>

                        <div>
                          <span className="text-[10px] text-slate-500 block uppercase">Associated Firewall Node</span>
                          <span className="font-semibold text-slate-200">
                            {fw.name}
                          </span>
                          <span className="text-[10px] text-slate-400 block mt-0.5">
                            {fw.ip} ({fw.type})
                          </span>
                        </div>
                      </div>

                      {/* Generated Live Firewall Rule Snippet */}
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-semibold text-slate-400 flex items-center gap-1.5">
                            <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                            Synthesized Kernel Enforcement Configuration
                          </span>
                          <button
                            type="button"
                            onClick={() => {
                              const snippet = rule.breachingHostDetails 
                                ? rule.generatedRuleSnippet.replace(/\$BREACH_IP/g, rule.breachingHostDetails.ip)
                                : rule.generatedRuleSnippet.replace(/\$BREACH_IP/g, '10.200.4.19');
                              handleCopy(snippet, rule.id);
                            }}
                            className="text-slate-400 hover:text-slate-200 flex items-center gap-1 font-mono text-[11px]"
                          >
                            {copiedKey === rule.id ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                            Copy Snippet
                          </button>
                        </div>

                        <pre className="p-3 rounded-lg bg-black/80 border border-slate-800 text-xs font-mono text-cyan-300/90 overflow-x-auto leading-relaxed">
                          {rule.breachingHostDetails
                            ? rule.generatedRuleSnippet.replace(/\$BREACH_IP/g, rule.breachingHostDetails.ip)
                            : rule.generatedRuleSnippet.replace(/\$BREACH_IP/g, '<BREACHING_HOST_IP>')}
                        </pre>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      ) : viewMode === 'asn_geofencing' ? (
        /* REGIONAL ASN GEOFENCING (EASTERN EUROPE & SOUTHEAST ASIA HIGH-RISK BLOCKING) */
        <AsnGeofencingPolicyPanel
          firewalls={firewalls}
          onInjectIpToTable={onInjectIpToTable}
          onSyncFleet={triggerFleetRuleSync}
        />
      ) : viewMode === 'oss_ebpf_bsd' ? (
        /* EBPF/XDP, UBUNTU, DEBIAN, OPENBSD (PF + OPENBGPD) & FREEBSD COMMERCIAL REPLACEMENT HUB */
        <EbpfBsdOpenBgpdReplacementHub />
      ) : viewMode === 'bsd_2026_templates' ? (
        /* OPENBSD 7.8 (PARALLEL TCP, AMD SEV-ES) & FREEBSD 15.0 (PKGBASE, 800G KTLS, PQC) FLEET TEMPLATES */
        <Bsd2026FleetTemplatesPanel />
      ) : viewMode === 'nsx' ? (
        /* VMWARE NSX-T 4.2 & NSX ADVANCED (ATP + AVI ALB WAF) CONTROL PLANE */
        <NsxControlPlanePanel
          firewalls={firewalls}
          onSyncNsxFleetNodes={handleNsxControlPlaneSynced}
          onSelectFirewallNode={(fwId) => {
            onSelectFw(fwId);
            setFilterType('nsx_sdn');
            setViewMode('nodes');
          }}
        />
      ) : (
        /* STANDARD & HYPERSCALE MULTI-TENANT FLEET NODES & TABLES VIEW */
        <>
          {/* Multi-Tenant +15,000 Firewall Hyperscale Control Plane */}
          <HyperscaleFleetCommandBar
            isHyperscaleMode={isHyperscaleMode}
            onToggleHyperscaleMode={(enabled) => {
              setIsHyperscaleMode(enabled);
              setSelectedRegion('ALL');
              setHealthFilter('all');
            }}
            coreCount={firewalls.length}
            globalFleetCount={allFleetRecords.length}
            scopedFleetCount={tenantScopedRecords.length}
            enforcingCount={enforcingCount}
            degradedCount={degradedCount}
            driftCount={driftCount}
            aggregateBlockedToday={aggregateBlockedToday}
            aggregateThroughputTbps={aggregateThroughputTbps}
            tenantAggregates={tenantAggregates}
            selectedTenantId={selectedTenantId}
            onSelectTenant={(tid) => {
              setSelectedTenantId(tid);
              setSelectedRegion('ALL');
            }}
            onProvisionTenant={handleProvisionTenant}
            regionAggregates={regionAggregates}
            selectedRegion={selectedRegion}
            onSelectRegion={setSelectedRegion}
            healthFilter={healthFilter}
            onSelectHealthFilter={setHealthFilter}
            rolloutState={rolloutState}
            onStartCanaryRollout={startCanaryRollout}
            onHaltCanaryRollout={haltCanaryRollout}
            onExportFleetDriftCsv={handleExportFleetDriftCsv}
          />

          {/* Live Animated Multi-OS Kernel Firewall Rule Synchronization Bar (OpenBSD PF · FreeBSD IPFW · Linux nftables) */}
          <MultiOsFleetSyncStatusBar
            firewalls={firewalls}
            nodeSyncStates={nodeSyncStates}
            onTriggerNodeRuleSync={triggerNodeRuleSync}
            onSelectOsFilter={(osType) => setFilterType(osType)}
          />

          {/* Filter Tabs and Search Bar */}
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 bg-slate-900 border border-slate-800 rounded-xl p-2.5">
            <div className="flex flex-wrap items-center gap-1">
              <button
                type="button"
                onClick={() => setFilterType('all')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                  filterType === 'all'
                    ? 'bg-slate-800 text-cyan-400 font-semibold shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
                }`}
              >
                All Platforms ({tenantScopedRecords.length.toLocaleString()})
              </button>
              <button
                type="button"
                onClick={() => setFilterType('openbsd_pf')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                  filterType === 'openbsd_pf'
                    ? 'bg-slate-800 text-cyan-400 font-semibold shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
                }`}
              >
                OpenBSD PF
              </button>
              <button
                type="button"
                onClick={() => setFilterType('freebsd_ipfw')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                  filterType === 'freebsd_ipfw'
                    ? 'bg-slate-800 text-cyan-400 font-semibold shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
                }`}
              >
                FreeBSD IPFW
              </button>
              <button
                type="button"
                onClick={() => setFilterType('linux_nftables')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                  filterType === 'linux_nftables'
                    ? 'bg-slate-800 text-cyan-400 font-semibold shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
                }`}
              >
                Linux nftables / eBPF
              </button>
              <button
                type="button"
                onClick={() => setFilterType('sovereign_eu')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                  filterType === 'sovereign_eu'
                    ? 'bg-slate-800 text-emerald-400 font-semibold shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
                }`}
              >
                Sovereign EU / K8s (Stormshield · OPNsense · Cilium)
              </button>
              <button
                type="button"
                onClick={() => setFilterType('nsx_sdn')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                  filterType === 'nsx_sdn'
                    ? 'bg-slate-800 text-purple-300 font-semibold shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
                }`}
              >
                VMware NSX-T &amp; NSX Advanced
              </button>
              <button
                type="button"
                onClick={() => setFilterType('commercial')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                  filterType === 'commercial'
                    ? 'bg-slate-800 text-cyan-400 font-semibold shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
                }`}
              >
                Commercial (Palo Alto · Fortinet · Cisco · Check Point)
              </button>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <div className="relative min-w-[240px] flex-1 sm:flex-initial">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  aria-label="Filter active firewall fleet nodes by name, tenant, VRF, platform, region, or IP address"
                  placeholder="Search 15,000+ nodes by name, tenant, VRF, IP, or region..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-8 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/70 transition-colors"
                />
                {searchTerm && (
                  <button
                    type="button"
                    onClick={() => setSearchTerm('')}
                    aria-label="Clear firewall node search"
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
              <span className="hidden xl:inline text-[11px] font-mono text-slate-400 tabular-nums whitespace-nowrap">
                {filteredRecords.length.toLocaleString()}/{tenantScopedRecords.length.toLocaleString()}
              </span>
              <button
                type="button"
                onClick={isHyperscaleMode ? startCanaryRollout : triggerFleetRuleSync}
                className="px-3 py-1.5 text-xs font-medium text-cyan-300 bg-slate-950 hover:bg-slate-800 border border-slate-700 hover:border-cyan-600/60 rounded-lg inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                title={
                  isHyperscaleMode
                    ? 'Launch safe 4-wave canary rollout across scoped multi-tenant fleet'
                    : 'Re-synchronize firewall rule policies across all fleet nodes'
                }
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isAnyNodeSyncing ? 'animate-spin text-cyan-400' : ''}`} />
                <span>
                  {isCanaryRollingOut
                    ? `Canary ${rolloutState.progressPct}%…`
                    : isAnyNodeSyncing
                      ? 'Syncing Fleet…'
                      : isHyperscaleMode
                        ? '4-Wave Canary Sync'
                        : 'Sync All Rules'}
                </span>
              </button>
            </div>
          </div>

          {/* Integrated VMware NSX-T & NSX Advanced Load Balancer (Avi) Fleet Policy Synchronization Strip */}
          <div
            data-testid="fleet-nsx-avi-sync-strip"
            className="bg-slate-900 border border-purple-800/60 rounded-xl p-4 flex flex-col xl:flex-row xl:items-center justify-between gap-4"
          >
            <div className="space-y-1.5 min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                <Network className="w-4 h-4 text-purple-400 shrink-0" />
                <span className="font-bold text-purple-300 uppercase">
                  VMware NSX-T &amp; NSX Advanced Load Balancer (Avi) Policy Sync
                </span>
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                    nsxAviSyncState.status === 'synced'
                      ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                      : nsxAviSyncState.status === 'syncing'
                        ? 'bg-cyan-950 text-cyan-300 border border-cyan-700'
                        : 'bg-amber-950 text-amber-300 border border-amber-700'
                  }`}
                >
                  {nsxAviSyncState.status === 'synced'
                    ? `SYNCED · REV ${nsxAviSyncState.revision}`
                    : nsxAviSyncState.status === 'syncing'
                      ? 'SYNCING DUAL-API…'
                      : '1 STAGED DIFF'}
                </span>
                <span className="text-slate-400 tabular-nums">
                  {nsxAviSyncState.nsxTPolicyCount} NSX-T DFW/T0 · {nsxAviSyncState.aviAlbPolicyCount} Avi ALB WAF
                </span>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span className="text-slate-500 tabular-nums">{nsxAviSyncState.lastSyncedUtc}</span>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                <span>{nsxAviSyncState.detail}</span>
                {nsxFleetNodes.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {nsxFleetNodes.map((node) => (
                      <button
                        key={node.id}
                        type="button"
                        onClick={() => {
                          setFilterType('nsx_sdn');
                          onSelectFw(node.id);
                        }}
                        className="px-2 py-0.5 rounded bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[10.5px] font-mono text-cyan-300 cursor-pointer transition-colors"
                      >
                        {node.name}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={nsxAviSyncState.status === 'syncing'}
                onClick={triggerNsxAndAviSync}
                className="px-3 py-1.5 rounded-lg bg-purple-400 hover:bg-purple-300 disabled:opacity-60 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer transition-colors whitespace-nowrap"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${nsxAviSyncState.status === 'syncing' ? 'animate-spin' : ''}`}
                />
                <span>
                  {nsxAviSyncState.status === 'syncing'
                    ? 'Syncing NSX-T & Avi…'
                    : 'Sync NSX-T & Avi Policies'}
                </span>
              </button>
              <button
                type="button"
                onClick={() => setViewMode('nsx')}
                className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-purple-700/70 text-purple-300 text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer transition-colors whitespace-nowrap"
              >
                <Layers className="w-3.5 h-3.5" />
                <span>Manage NSX &amp; Avi Plane</span>
              </button>
            </div>
          </div>

          {/* Main Grid: Left Virtualized Multi-Tenant List + Right Detailed Workspace */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Left Column: 60 FPS Virtualized Multi-Tenant Firewall Cards */}
            <div className="lg:col-span-5 space-y-3">
              {filteredRecords.length === 0 ? (
                <div className="p-6 rounded-xl bg-slate-900 border border-slate-800 text-center space-y-2">
                  <div className="text-sm font-semibold text-slate-200">
                    No firewall nodes match your active tenant, region, or search filter
                  </div>
                  <p className="text-xs text-slate-400">
                    Search by node name, tenant code, VRF ID, platform, region, or IP address.
                  </p>
                  <button
                    type="button"
                    onClick={() => {
                      setSearchTerm('');
                      setFilterType('all');
                      setSelectedTenantId('ALL');
                      setSelectedRegion('ALL');
                      setHealthFilter('all');
                    }}
                    className="mt-1 px-3 py-1.5 text-xs font-medium text-cyan-300 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors cursor-pointer"
                  >
                    Reset Tenant, Region &amp; Search Filters
                  </button>
                </div>
              ) : (
                <VirtualizedFirewallList
                  items={filteredRecords}
                  selectedFwId={activeFw.id}
                  onSelectFw={(rec) => onSelectFw(rec.id)}
                  getSyncMeta={getSyncMeta}
                  onSyncNode={triggerNodeRuleSync}
                  nodeMicrosegSummaries={nodeMicrosegSummaries}
                  isHyperscaleMode={isHyperscaleMode}
                />
              )}
            </div>

            {/* Right Column: Active Node Deep Dive & Dynamic Table Management */}
            <div className="firewall-card-container lg:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
              {rbacDenialBanner && (
                <div
                  role="alert"
                  className="p-3.5 rounded-xl bg-rose-950/60 border border-rose-500/50 text-rose-200 text-xs flex items-start justify-between gap-3"
                >
                  <div className="flex items-start gap-2.5 min-w-0">
                    <Lock className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                    <div className="space-y-0.5 min-w-0">
                      <div className="font-mono font-bold text-rose-100">
                        RBAC / ABAC Policy Blocked ({rbacDenialBanner.policyId}) · Action:{' '}
                        {rbacDenialBanner.action}
                      </div>
                      <div className="text-rose-200/90">{rbacDenialBanner.reason}</div>
                      <div className="text-[11px] font-mono text-rose-300/80">
                        Active Persona: {activeSubject.role} · Clearance:{' '}
                        {activeSubject.clearanceLevel} · TPM Trust: {activeSubject.deviceTrustScore}
                        /100
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setRbacDenialBanner(null)}
                    className="text-rose-300 hover:text-white shrink-0 cursor-pointer"
                    aria-label="Dismiss policy denial alert"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              )}
              {(() => {
                const activeSync = activeRecord
                  ? getSyncMeta(activeRecord)
                  : {
                      state: 'synced' as RuleSyncStatus,
                      lastSyncedAt: 'Just synced',
                      latencyMs: 3,
                    };
                return (
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-800">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <h2 className="text-base font-bold text-slate-100">{activeFw.name}</h2>
                        {activeRecord && (
                          <span
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-indigo-700/70 bg-indigo-950/60 text-indigo-200 text-[10px] font-mono font-bold whitespace-nowrap"
                            title={`Tenant: ${activeRecord.tenantName} · Trust Domain: ${activeRecord.spiffeTrustDomain}`}
                          >
                            <Building2 className="w-3 h-3 text-indigo-300" />
                            <span>
                              {activeRecord.tenantShortCode} · {activeRecord.vrfId} · VNI {activeRecord.vni}
                            </span>
                          </span>
                        )}
                        <span
                          key={`active-policy-${activeFw.id}-${activeFw.status}`}
                          className={`fw-policy-status-indicator inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded border text-[11px] font-mono font-bold uppercase whitespace-nowrap ${
                            activeFw.status === 'enforcing'
                              ? 'fw-policy-status-enforcing bg-emerald-950/75 text-emerald-200 border-emerald-600/70'
                              : activeFw.status === 'monitoring'
                                ? 'fw-policy-status-monitoring bg-sky-950/75 text-sky-200 border-sky-600/70'
                                : 'fw-policy-status-drift bg-amber-950/75 text-amber-200 border-amber-600/70'
                          }`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full fw-policy-status-dot ${
                              activeFw.status === 'enforcing'
                                ? 'bg-emerald-400'
                                : activeFw.status === 'monitoring'
                                  ? 'bg-sky-400'
                                  : 'bg-amber-400'
                            }`}
                          />
                          <span>Policy: {activeFw.status}</span>
                        </span>
                        <span
                          key={`active-sync-${activeFw.id}-${activeSync.state}`}
                          className={`fw-sync-badge fw-policy-status-indicator inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded border text-[11px] font-mono font-semibold whitespace-nowrap ${
                            activeSync.state === 'syncing'
                              ? 'fw-sync-badge-syncing bg-cyan-950/70 text-cyan-300 border-cyan-700'
                              : activeSync.state === 'drift'
                                ? 'fw-sync-badge-drift fw-policy-status-drift bg-amber-950/60 text-amber-300 border-amber-700'
                                : 'fw-sync-badge-synced bg-emerald-950/60 text-emerald-300 border-emerald-800'
                          }`}
                        >
                          {activeSync.state === 'syncing' ? (
                            <RefreshCw className="w-3 h-3 animate-spin" />
                          ) : activeSync.state === 'drift' ? (
                            <AlertTriangle className="w-3 h-3" />
                          ) : (
                            <CheckCircle2 className="w-3 h-3" />
                          )}
                          <span>
                            {activeSync.state === 'syncing'
                              ? 'Synchronizing Policy…'
                              : activeSync.state === 'drift'
                                ? 'Rule Drift Detected'
                                : `Rules Synced · ${activeSync.latencyMs}ms`}
                          </span>
                        </span>
                      </div>
                      <p className="text-xs text-slate-400 font-mono mt-1 tabular-nums break-words">
                        Node IP: {activeFw.ip} · Engine: {activeFw.type} · {activeFw.activeRulesCount} active rules · Last sync: {activeSync.lastSyncedAt}
                        {activeRecord ? ` · ${activeRecord.spiffeTrustDomain}` : ''}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        aria-pressed={cardSocAutoAlertArmed}
                        onClick={() => {
                          const next = !cardSocAutoAlertArmed;
                          setCardSocAutoAlertArmed(next);
                          if (next) {
                            window.setTimeout(() => {
                              document
                                .getElementById('fw-volumetric-trend-card')
                                ?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
                            }, 50);
                          }
                        }}
                        className={`px-3 py-1.5 text-xs font-mono font-bold rounded-lg border flex items-center gap-1.5 transition-all whitespace-nowrap cursor-pointer ${
                          cardSocAutoAlertArmed
                            ? 'bg-amber-500/25 hover:bg-amber-500/35 text-amber-100 border-amber-400 shadow-[0_0_12px_rgba(245,158,11,0.35)]'
                            : 'bg-rose-600 hover:bg-rose-500 text-white border-rose-400 shadow-[0_0_12px_rgba(244,63,94,0.38)]'
                        }`}
                        title="Arm automated alerting trigger to immediately notify the SOC team when volumetric traffic exceeds the 24-hour reference threshold"
                      >
                        {cardSocAutoAlertArmed ? (
                          <Radio className="w-3.5 h-3.5 text-amber-300 animate-pulse" />
                        ) : (
                          <BellRing className="w-3.5 h-3.5" />
                        )}
                        <span>
                          {cardSocAutoAlertArmed ? 'SOC Alert Armed' : 'Auto-Alert SOC'}
                        </span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          const next = !cardDryRunOpen;
                          setCardDryRunOpen(next);
                          if (next) {
                            window.setTimeout(() => {
                              document
                                .getElementById('fw-microseg-policy-table')
                                ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                            }, 60);
                          }
                        }}
                        className={`px-3 py-1.5 text-xs font-mono font-semibold rounded-lg border flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer ${
                          cardDryRunOpen
                            ? 'bg-cyan-500/20 text-cyan-200 border-cyan-400/80'
                            : 'text-cyan-300 bg-slate-950 hover:bg-slate-800 border-cyan-700/70 hover:border-cyan-400/80'
                        }`}
                        title="Run pre-flight dry-run policy simulation against sample packet payloads"
                      >
                        <FlaskConical className="w-3.5 h-3.5 text-cyan-400" />
                        <span>{cardDryRunOpen ? 'Close Dry-Run' : 'Pre-Flight Dry-Run'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => triggerNodeRuleSync(activeFw.id)}
                        className="px-3 py-1.5 text-xs font-medium text-cyan-300 bg-slate-950 hover:bg-slate-800 rounded-lg border border-slate-700 flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
                      >
                        <RefreshCw
                          className={`w-3.5 h-3.5 ${
                            activeSync.state === 'syncing' ? 'animate-spin text-cyan-400' : ''
                          }`}
                        />
                        Sync Rules
                      </button>
                      <button
                        type="button"
                        data-testid="fw-card-export-signed-audit"
                        disabled={isExportingSignedAudit}
                        onClick={async () => {
                          setIsExportingSignedAudit(true);
                          try {
                            const receipt = await exportSignedFirewallPolicyAuditJson({
                              node: activeFw,
                              exportedBy: `${activeSubject.role} (${activeSubject.clearanceLevel})`,
                              securityZoneFilter: cardSecurityZoneFilter,
                              syncState: activeSync.state,
                              tenantMeta: activeRecord
                                ? {
                                    tenantShortCode: activeRecord.tenantShortCode,
                                    tenantName: activeRecord.tenantName,
                                    vrfId: activeRecord.vrfId,
                                    vni: activeRecord.vni,
                                    spiffeTrustDomain: activeRecord.spiffeTrustDomain,
                                  }
                                : null,
                              quarantinedIps: Array.from(quarantinedIps),
                              volumetricContext: {
                                seedKey: `${activeFw.id}:${cardSecurityZoneFilter}:${focusedTrendPolicy?.id ?? 'ALL'}`,
                                totalHits24h: focusedTrendPolicy
                                  ? Math.max(8_400, focusedTrendPolicy.hitCount24h)
                                  : Math.max(12_400, activeFw.blockedToday * 3),
                                dominantRuleCode: focusedTrendPolicy?.id ?? 'R-101',
                                sigmaTolerance: 2.0,
                                windowMode: cardTrendWindow,
                              },
                            });
                            setLastSignedAuditReceipt(receipt);
                          } finally {
                            setIsExportingSignedAudit(false);
                          }
                        }}
                        className="px-3 py-1.5 text-xs font-mono font-bold text-emerald-50 bg-emerald-600/30 hover:bg-emerald-500/40 rounded-lg border border-emerald-400 shadow-[0_0_14px_rgba(16,185,129,0.28)] flex items-center gap-1.5 transition-all whitespace-nowrap cursor-pointer disabled:opacity-60"
                        title="Download active ruleset and volumetric logs as a cryptographically signed (SHA-256 + ECDSA-P256) JSON audit package"
                      >
                        {lastSignedAuditReceipt &&
                        lastSignedAuditReceipt.nodeName === activeFw.name ? (
                          <FileCheck2 className="w-3.5 h-3.5 text-emerald-300" />
                        ) : (
                          <Download className="w-3.5 h-3.5 text-emerald-300" />
                        )}
                        <span>
                          {isExportingSignedAudit ? 'Signing Audit…' : 'Export Signed Audit JSON'}
                        </span>
                      </button>
                      <button
                        type="button"
                        onClick={() => handleSimulateCli(activeFw)}
                        className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 rounded-lg border border-slate-700 flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
                      >
                        <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                        Query Kernel State
                      </button>
                    </div>
                  </div>
                );
              })()}

              {/* Interactive Card Header Quick-Filter by Source IP or CIDR Range */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 px-3 py-2 rounded-xl bg-slate-950/90 border border-cyan-500/35 font-mono text-xs">
                <div className="relative flex-1 min-w-[220px] flex items-center">
                  <Network className="w-3.5 h-3.5 text-cyan-400 absolute left-2.5 pointer-events-none" />
                  <input
                    type="text"
                    data-testid="fw-header-source-ip-filter"
                    value={cardSourceIpFilter}
                    onChange={(e) => setCardSourceIpFilter(e.target.value)}
                    aria-label="Filter active policy rows by source IP or CIDR range"
                    placeholder="Quick-filter active policy rows by Source IP or CIDR (e.g. 10.42.10.0/24, 172.20.40.0/24)..."
                    className="w-full bg-slate-900/90 border border-slate-700/90 rounded-lg pl-8 pr-20 py-1.5 text-[11.5px] text-slate-100 placeholder-slate-400 focus:outline-none focus:border-cyan-400 transition-colors"
                  />
                  {cardSourceIpFilter.trim() && (
                    <div className="absolute right-2 flex items-center gap-1">
                      {isValidIpv4Cidr(cardSourceIpFilter) && (
                        <span className="px-1.5 py-0.5 rounded bg-emerald-950/90 border border-emerald-500/70 text-[9px] font-bold uppercase text-emerald-300">
                          CIDR
                        </span>
                      )}
                      {!isValidIpv4Cidr(cardSourceIpFilter) &&
                        isValidIpv4Address(cardSourceIpFilter) && (
                          <span className="px-1.5 py-0.5 rounded bg-cyan-950/90 border border-cyan-500/70 text-[9px] font-bold uppercase text-cyan-200">
                            IPv4
                          </span>
                        )}
                      <button
                        type="button"
                        onClick={() => setCardSourceIpFilter('')}
                        aria-label="Clear source IP or CIDR filter"
                        className="p-0.5 text-slate-400 hover:text-white cursor-pointer"
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-1.5 shrink-0 text-[10px]">
                  {(['10.42.0.0/16', '10.42.10.0/24', '172.20.40.0/24'] as const).map(
                    (presetCidr) => {
                      const isActivePreset = cardSourceIpFilter.trim() === presetCidr;
                      return (
                        <button
                          key={presetCidr}
                          type="button"
                          onClick={() => {
                            const nextVal = isActivePreset ? '' : presetCidr;
                            setCardSourceIpFilter(nextVal);
                            if (nextVal && cardSecurityZoneFilter !== 'ALL') {
                              setCardSecurityZoneFilter('ALL');
                            }
                          }}
                          className={`px-2 py-0.5 rounded border transition-colors cursor-pointer tabular-nums ${
                            isActivePreset
                              ? 'bg-cyan-500/25 border-cyan-400 text-cyan-100 font-bold'
                              : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-cyan-500/60 hover:text-cyan-200'
                          }`}
                        >
                          {presetCidr}
                        </button>
                      );
                    }
                  )}
                  {cardSourceIpFilter.trim() && (
                    <button
                      type="button"
                      onClick={() => {
                        document
                          .getElementById('fw-microseg-policy-table')
                          ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                      }}
                      className="px-2 py-0.5 rounded bg-cyan-600/25 hover:bg-cyan-600/40 border border-cyan-400/75 text-cyan-100 font-bold cursor-pointer"
                    >
                      View Matches ↓
                    </button>
                  )}
                </div>
              </div>

              {lastSignedAuditReceipt && (
                <div
                  role="status"
                  className="rounded-lg border border-emerald-500/60 bg-emerald-950/45 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-emerald-100"
                >
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 min-w-0">
                    <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-500 text-slate-950 text-[9.5px] font-extrabold uppercase">
                      <FileCheck2 className="w-3 h-3" />
                      <span>SIGNED AUDIT PACKAGE</span>
                    </span>
                    <span className="font-bold text-white truncate">
                      {lastSignedAuditReceipt.filename}
                    </span>
                    <span className="text-cyan-200 tabular-nums">
                      {lastSignedAuditReceipt.activeRulesExported} rules ·{' '}
                      {lastSignedAuditReceipt.volumetricLogEntries}h logs ·{' '}
                      {lastSignedAuditReceipt.volumetricAnomalyCount} anomalies
                    </span>
                    <span className="text-emerald-200/90 tabular-nums">
                      {lastSignedAuditReceipt.signatureAlgorithm} · Sig:{' '}
                      <strong className="text-white">
                        {lastSignedAuditReceipt.signatureFingerprint}
                      </strong>
                    </span>
                    <span className="text-emerald-300/85 tabular-nums">
                      SHA-256: {lastSignedAuditReceipt.payloadSha256.slice(0, 14)}…
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setLastSignedAuditReceipt(null)}
                    aria-label="Dismiss signed JSON export receipt"
                    className="text-emerald-300 hover:text-white cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}

              {/* Dedicated Security Zone Policy Filter Bar (IT Campus / DMZ / OT Subnets) */}
              <div
                className={`fw-zone-filter-bar flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl border transition-colors ${
                  cardSecurityZoneFilter === 'ALL'
                    ? 'bg-slate-950/85 border-slate-800'
                    : cardSecurityZoneFilter === 'IT_CAMPUS'
                      ? 'bg-sky-950/35 border-sky-600/65'
                      : cardSecurityZoneFilter === 'DMZ'
                        ? 'bg-violet-950/35 border-violet-600/65'
                        : 'bg-amber-950/35 border-amber-600/65'
                }`}
              >
                <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                  <SecurityZoneFilterDropdown
                    id="fw-card-zone-filter"
                    value={cardSecurityZoneFilter}
                    onChange={setCardSecurityZoneFilter}
                    counts={cardZoneCounts}
                    align="left"
                    labelPrefix="Security Zone:"
                  />
                  <div className="text-[11px] font-mono text-slate-300 leading-snug">
                    {cardSecurityZoneFilter === 'ALL' ? (
                      <span>
                        Viewing all <strong className="text-slate-100 tabular-nums">{cardZoneCounts.total}</strong> subnet policy rules (
                        <span className="text-sky-300 tabular-nums">{cardZoneCounts.IT_CAMPUS} IT Campus</span> ·{' '}
                        <span className="text-violet-300 tabular-nums">{cardZoneCounts.DMZ} DMZ</span> ·{' '}
                        <span className="text-amber-300 tabular-nums">{cardZoneCounts.OT_SUBNETS} OT Subnets</span>)
                      </span>
                    ) : (
                      <span>
                        Isolated{' '}
                        <strong className="text-slate-100">
                          {cardSecurityZoneFilter === 'IT_CAMPUS'
                            ? 'IT Campus (10.42.0.0/16 · Purdue L4)'
                            : cardSecurityZoneFilter === 'DMZ'
                              ? 'DMZ (172.20.40.0/24 · Purdue L3.5)'
                              : 'OT Subnets (172.20.42.0/24 & 172.20.90.0/24 · L1/L2)'}
                        </strong>{' '}
                        ·{' '}
                        <span className="text-cyan-300 tabular-nums font-semibold">
                          {cardZoneCounts[cardSecurityZoneFilter]} matching policies
                        </span>
                      </span>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => {
                      document
                        .getElementById('fw-microseg-policy-table')
                        ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                    }}
                    className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono font-semibold text-cyan-300 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    View Policy Rules
                  </button>
                  {cardSecurityZoneFilter !== 'ALL' && (
                    <button
                      type="button"
                      onClick={() => setCardSecurityZoneFilter('ALL')}
                      className="px-2.5 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 border border-cyan-700/70 text-[11px] font-mono font-semibold text-cyan-200 transition-colors whitespace-nowrap cursor-pointer"
                    >
                      Show All Zones
                    </button>
                  )}
                </div>
              </div>

              {/* Interactive D3.js 24h Historical Hit-Spike & Volumetric Anomaly Mini-Trend Chart */}
              <div id="fw-volumetric-trend-card" className="space-y-4">
                {focusedTrendPolicy && (
                  <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 rounded-lg bg-cyan-950/55 border border-cyan-500/60 text-[11px] font-mono text-cyan-100">
                    <span>
                      Inspecting 24h volumetric trend for active policy{' '}
                      <strong className="text-white">{focusedTrendPolicy.id}</strong> (
                      {focusedTrendPolicy.name})
                    </span>
                    <button
                      type="button"
                      onClick={() => setFocusedTrendPolicy(null)}
                      className="px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-cyan-500/70 text-[10px] font-bold text-cyan-200 cursor-pointer"
                    >
                      Reset to Node Aggregate
                    </button>
                  </div>
                )}
                <FirewallRuleHitTrendD3
                  title={
                    focusedTrendPolicy
                      ? `${cardTrendWindow} Hit Spikes & Volumetric Anomalies (${focusedTrendPolicy.id} · ${activeFw.name})`
                      : `${cardTrendWindow} Hit Spikes & Volumetric Anomalies (${activeFw.name})`
                  }
                  subtitle="Interactive D3.js hit trajectory with toggleable 24h anomaly threshold · Filter 1h/6h/12h/24h or click spikes to quarantine source IP"
                  nodeName={activeFw.name}
                  seedKey={`${activeFw.id}:${cardSecurityZoneFilter}:${focusedTrendPolicy?.id ?? 'ALL'}`}
                  totalHits24h={
                    focusedTrendPolicy
                      ? Math.max(8_400, focusedTrendPolicy.hitCount24h)
                      : Math.max(12_400, activeFw.blockedToday * 3)
                  }
                  dominantRuleCode={focusedTrendPolicy?.id ?? 'R-101'}
                  quarantinedIps={quarantinedIps}
                  externalWindowMode={cardTrendWindow}
                  onExternalWindowModeChange={(win) => {
                    setCardTrendWindow(win);
                    setCardSyncedCrosshairSlot(null);
                  }}
                  externalShowThresholdLine={cardShowThresholdLine}
                  onExternalShowThresholdLineChange={setCardShowThresholdLine}
                  externalSyncedSlotIndex={cardSyncedCrosshairSlot}
                  onExternalSyncedSlotChange={setCardSyncedCrosshairSlot}
                  externalSocAutoAlertArmed={cardSocAutoAlertArmed}
                  onExternalSocAutoAlertArmedChange={setCardSocAutoAlertArmed}
                  onTriggerSocVolumetricAlert={handleSocVolumetricAlert}
                  onQuickQuarantineSpikeIp={(ip, reason) =>
                    handleQuarantinePolicyIp(
                      ip,
                      focusedTrendPolicy?.id ?? 'R-101',
                      reason,
                      activeFw.id
                    )
                  }
                />

                <FirewallRuleHitMiniBarD3
                  title={`Top Active Rules — Hit Distribution (${activeFw.name})`}
                  subtitle={`${activeFw.activeRulesCount} active rules · ${activeFw.blockedToday.toLocaleString()} blocked today · Click any rule bar to preview CLI match`}
                  rules={(() => {
                    const base = Math.max(1200, activeFw.blockedToday || 14200);
                    const dynEntries = activeFw.activeDynamicTables.reduce(
                      (sum, tbl) => sum + tbl.entryCount,
                      0
                    );
                    const nodeRules: MiniRuleHitDatum[] = [
                      {
                        id: `${activeFw.id}-r101`,
                        ruleCode: 'R-101',
                        label: 'Block C2 & Brute-Force Dynamic Table',
                        action: 'BLOCK',
                        hitCount24h: Math.round(base * 0.42 + dynEntries * 9),
                        hitsPerMin: Number(((base * 0.42) / 1440).toFixed(1)),
                      },
                      {
                        id: `${activeFw.id}-r104`,
                        ruleCode: 'R-104',
                        label: 'SYN Flood & State Table Rate-Limit',
                        action: 'RATE_LIMIT',
                        hitCount24h: Math.round(base * 0.24 + 420),
                        hitsPerMin: Number(((base * 0.24) / 1440).toFixed(1)),
                      },
                      {
                        id: `${activeFw.id}-r108`,
                        ruleCode: 'R-108',
                        label: 'PQC Hybrid ML-KEM-1024 Tunnel Ingress',
                        action: 'PQC_ENCLAVE',
                        hitCount24h: Math.round(base * 0.19 + 880),
                        hitsPerMin: Number(((base * 0.19) / 1440).toFixed(1)),
                      },
                      {
                        id: `${activeFw.id}-r112`,
                        ruleCode: 'R-112',
                        label: 'OT Purdue L3.5 Modbus/OPC-UA Guard',
                        action: 'BLOCK',
                        hitCount24h: Math.round(base * 0.15 + 310),
                        hitsPerMin: Number(((base * 0.15) / 1440).toFixed(1)),
                      },
                      {
                        id: `${activeFw.id}-r118`,
                        ruleCode: 'R-118',
                        label: 'VXLAN / GENEVE Verified Tenant VNI Pass',
                        action: 'ALLOW',
                        hitCount24h: Math.round(base * 0.31 + 1150),
                        hitsPerMin: Number(((base * 0.31) / 1440).toFixed(1)),
                      },
                      {
                        id: `${activeFw.id}-r125`,
                        ruleCode: 'R-125',
                        label: 'Geo-IP High-Risk ASN Drop Policy',
                        action: 'BLOCK',
                        hitCount24h: Math.round(base * 0.18 + 260),
                        hitsPerMin: Number(((base * 0.18) / 1440).toFixed(1)),
                      },
                      {
                        id: `${activeFw.id}-r131`,
                        ruleCode: 'R-131',
                        label: 'SPIFFE SVID mTLS East-West Allow',
                        action: 'ALLOW',
                        hitCount24h: Math.round(base * 0.27 + 640),
                        hitsPerMin: Number(((base * 0.27) / 1440).toFixed(1)),
                      },
                    ];
                    return nodeRules;
                  })()}
                  onSelectRule={(ruleId) => {
                    const ruleCode = ruleId.split('-').slice(-2).join('-').toUpperCase();
                    setCliOutput(
                      `# Active Rule Hit Telemetry Inspection (${activeFw.name})\n` +
                        `pfctl -vvs rules | grep -A 2 "${ruleCode}"\n` +
                        `[OK] ${ruleCode} · Enforcing on ${activeFw.ip} (${activeFw.type}) · Zero shadow conflicts`
                    );
                  }}
                />
              </div>

              {/* OpenBSD CARP Virtual IP Sync & Master/Backup Failover Controls */}
              {activeFw.type === 'openbsd_pf' && (
                <OpenBsdCarpHaPanel
                  firewall={activeFw}
                  onEmitCliOutput={(output) => setCliOutput(output)}
                  onTriggerRuleSync={triggerNodeRuleSync}
                />
              )}

              {/* Interactive D3 Geo-IP Threat Origin Map & VXLAN / GENEVE Architecture Diagrams */}
              <FirewallGeoOverlayIntelPanel
                activeFw={activeFw}
                activeRecord={activeRecord}
                securityZoneFilter={cardSecurityZoneFilter}
                onBlockOriginIp={(fwId, ip, cliCommand) => {
                  const targetTable = activeFw.activeDynamicTables[0]?.tableName || '<bruteforce>';
                  handleInjectActiveNodeIp(fwId, targetTable, ip);
                  setCliOutput(cliCommand);
                  triggerNodeRuleSync(fwId);
                }}
                onEmitCliOutput={(output) => setCliOutput(output)}
              />

              {/* Zero Trust IT <-> OT Security Zone Microsegmentation Rules */}
              <FirewallZoneMicrosegPanel
                activeFw={activeFw}
                externalZoneFilter={cardSecurityZoneFilter}
                onExternalZoneFilterChange={setCardSecurityZoneFilter}
                onZoneCountsChange={setCardZoneCounts}
                externalDryRunOpen={cardDryRunOpen}
                onExternalDryRunOpenChange={setCardDryRunOpen}
                onSyncNode={triggerNodeRuleSync}
                onEmitCliOutput={(output) => setCliOutput(output)}
                onSummaryChange={(fwId, summary) => {
                  setNodeMicrosegSummaries((prev) => ({
                    ...prev,
                    [fwId]: summary,
                  }));
                }}
                quarantinedIps={quarantinedIps}
                externalSourceIpFilter={cardSourceIpFilter}
                onExternalSourceIpFilterChange={setCardSourceIpFilter}
                trendWindow={cardTrendWindow}
                showThresholdLine={cardShowThresholdLine}
                syncedCrosshairSlot={cardSyncedCrosshairSlot}
                onSyncedCrosshairSlotChange={setCardSyncedCrosshairSlot}
                selectedTrendRuleId={focusedTrendPolicy?.id ?? null}
                onSelectRuleForTrend={(rule) => {
                  setFocusedTrendPolicy(rule);
                  if (rule) {
                    window.setTimeout(() => {
                      document
                        .getElementById('fw-volumetric-trend-card')
                        ?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
                    }, 40);
                  }
                }}
                onQuarantineSourceIp={(ip, ruleId, ruleName) =>
                  handleQuarantinePolicyIp(ip, ruleId, ruleName, activeFw.id)
                }
                onReleaseQuarantinedIp={(ip, ruleId) =>
                  handleReleaseQuarantinedIp(ip, ruleId, activeFw.id)
                }
              />

              {/* Dynamic Tables & IP Blacklist Ingestion */}
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                    <Layers className="w-3.5 h-3.5 text-cyan-400" />
                    Active Dynamic Kernel Tables &amp; Address Sets
                  </span>
                  <span className="text-xs text-slate-500 font-mono">
                    Zero-reload instant kernel update
                  </span>
                </div>

                {/* Quick Add IP Input */}
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={newIpInput}
                    onChange={(e) => setNewIpInput(e.target.value)}
                    placeholder="Enter IPv4 or CIDR..."
                    className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/60"
                  />
                  <button
                    type="button"
                    onClick={() => {
                      if (newIpInput) {
                        const targetTable = activeFw.activeDynamicTables[0]?.tableName || '<bruteforce>';
                        handleInjectActiveNodeIp(activeFw.id, targetTable, newIpInput);
                      }
                    }}
                    className="px-3 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg flex items-center gap-1 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    Inject Blacklist IP
                  </button>
                </div>

                {/* Active tables */}
                <div className="space-y-2">
                  {activeFw.activeDynamicTables.map((t, idx) => (
                    <div key={idx} className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-2">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-bold font-mono text-slate-200">{t.tableName}</span>
                        <span className="text-slate-400 font-mono text-[11px] tabular-nums">
                          {t.entryCount} dynamic entries
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-1.5 font-mono text-xs">
                        {t.sampleEntries.map((ip, ipIdx) => (
                          <div
                            key={ipIdx}
                            className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300 text-[11px]"
                          >
                            <span>{ip}</span>
                            <button
                              type="button"
                              onClick={() => {
                                handleRemoveActiveNodeIp(activeFw.id, t.tableName, ip);
                              }}
                              className="text-slate-400 hover:text-red-400 transition-colors cursor-pointer"
                              title="Remove IP from table"
                            >
                              <Trash2 className="w-3 h-3" />
                            </button>
                          </div>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Active Configuration Snippet */}
              <div className="space-y-2 pt-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5 text-cyan-400" />
                    Active Production Configuration ({activeFw.type === 'openbsd_pf' ? 'pf.conf' : activeFw.type === 'freebsd_ipfw' ? 'ipfw.rules' : activeFw.type === 'linux_nftables' ? 'nftables.conf' : activeFw.type === 'stormshield_sns' ? 'Stormshield SNS Policy' : activeFw.type === 'opnsense' ? 'OPNsense REST / PF' : activeFw.type === 'checkpoint_quantum' ? 'Check Point SAM / Gaia' : activeFw.type === 'cilium_tetragon' ? 'CiliumNetworkPolicy YAML' : activeFw.type === 'vmware_nsxt' ? 'NSX-T 4.2 Policy API JSON' : activeFw.type === 'vmware_nsx_advanced' ? 'NSX Advanced ATP / Avi WAF JSON' : 'Security Policy XML'})
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={isExportingSignedAudit}
                      onClick={async () => {
                        setIsExportingSignedAudit(true);
                        try {
                          const receipt = await exportSignedFirewallPolicyAuditJson({
                            node: activeFw,
                            exportedBy: `${activeSubject.role} (${activeSubject.clearanceLevel})`,
                            securityZoneFilter: cardSecurityZoneFilter,
                            syncState: activeRecord ? getSyncMeta(activeRecord).state : 'synced',
                            tenantMeta: activeRecord
                              ? {
                                  tenantShortCode: activeRecord.tenantShortCode,
                                  tenantName: activeRecord.tenantName,
                                  vrfId: activeRecord.vrfId,
                                  vni: activeRecord.vni,
                                  spiffeTrustDomain: activeRecord.spiffeTrustDomain,
                                }
                              : null,
                            quarantinedIps: Array.from(quarantinedIps),
                            volumetricContext: {
                              seedKey: `${activeFw.id}:${cardSecurityZoneFilter}`,
                              totalHits24h: Math.max(12_400, activeFw.blockedToday * 3),
                              dominantRuleCode: 'R-101',
                              sigmaTolerance: 2.0,
                            },
                          });
                          setLastSignedAuditReceipt(receipt);
                        } finally {
                          setIsExportingSignedAudit(false);
                        }
                      }}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-emerald-600/25 hover:bg-emerald-600/40 border border-emerald-400/75 text-emerald-100 text-[11px] font-mono font-bold transition-all cursor-pointer disabled:opacity-60"
                      title="Download active ruleset and 24-hour volumetric logs as a cryptographically signed (SHA-256 + ECDSA-P256) JSON audit package"
                    >
                      <Download className="w-3 h-3 text-emerald-300" />
                      <span>
                        {isExportingSignedAudit
                          ? 'Signing Audit…'
                          : 'Export Ruleset & Volumetric Audit'}
                      </span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleCopy(activeFw.configPreview, 'config')}
                      className="text-xs text-slate-400 hover:text-slate-200 flex items-center gap-1 cursor-pointer"
                    >
                      {copiedKey === 'config' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      Copy Config
                    </button>
                  </div>
                </div>

                <pre className="bg-slate-950 border border-slate-800 rounded-lg p-3 text-xs font-mono text-cyan-300/90 overflow-x-auto leading-relaxed max-h-56">
                  {activeFw.configPreview}
                </pre>
              </div>

              {/* CLI Output Diagnostic Drawer if simulated */}
              {cliOutput && (
                <div className="space-y-2 pt-2 border-t border-slate-800">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                      <Terminal className="w-3.5 h-3.5 text-emerald-400" />
                      Live Kernel Command Output
                    </span>
                    <button
                      type="button"
                      onClick={() => setCliOutput(null)}
                      className="text-xs text-slate-400 hover:text-slate-200"
                    >
                      Close Terminal
                    </button>
                  </div>
                  <pre className="bg-black/90 border border-emerald-950 rounded-lg p-3 text-xs font-mono text-emerald-400/90 overflow-x-auto leading-relaxed max-h-48">
                    {cliOutput}
                  </pre>
                </div>
              )}
            </div>
          </div>

          {/* Recharts Rule Usage Frequency & Hit-Count Breakdown */}
          {activeFw && (
            <FirewallRuleUsageChart
              firewalls={firewalls}
              activeFw={activeFw}
              nodeSyncStates={activeNodeEffectiveSyncStates}
              onSyncNode={triggerNodeRuleSync}
              externalZoneFilter={cardSecurityZoneFilter}
              onExternalZoneFilterChange={setCardSecurityZoneFilter}
              externalSourceIpFilter={cardSourceIpFilter}
              onExternalSourceIpFilterChange={setCardSourceIpFilter}
              quarantinedIps={quarantinedIps}
              onQuarantineSourceIp={(ip, ruleId, ruleName, nodeId) =>
                handleQuarantinePolicyIp(ip, ruleId, ruleName, nodeId)
              }
              onReleaseQuarantinedIp={(ip, ruleId, nodeId) =>
                handleReleaseQuarantinedIp(ip, ruleId, nodeId)
              }
              onTriggerSocVolumetricAlert={handleSocVolumetricAlert}
            />
          )}
        </>
      )}

      {/* CREATE ADAPTIVE RULE MODAL */}
      {isCreateModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-200">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-2xl max-h-[90vh] overflow-y-auto shadow-2xl p-6 space-y-5">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <div className="p-1.5 rounded-lg bg-cyan-950 border border-cyan-800 text-cyan-400">
                  <Zap className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-slate-100">
                    Create New Adaptive Firewall Rule
                  </h3>
                  <p className="text-xs text-slate-400">
                    Define conditional logic to enforce firewall restrictions based on real-time EDR health
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setIsCreateModalOpen(false)}
                className="p-1 text-slate-400 hover:text-slate-200 rounded-lg hover:bg-slate-800"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleCreateRule} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Adaptive Rule Name
                </label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Critical Host Isolation on High Anomaly Score"
                  value={newRuleName}
                  onChange={(e) => setNewRuleName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    EDR Metric Condition
                  </label>
                  <select
                    value={newMetric}
                    onChange={(e) => setNewMetric(e.target.value as any)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="anomalyScore">Host Anomaly Score (0-100)</option>
                    <option value="suspiciousEventsCount">Suspicious Syscalls Count</option>
                    <option value="cpuUsage">Host CPU Usage (%)</option>
                    <option value="quarantineStatus">Host Status Flag</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Comparison Operator
                  </label>
                  <select
                    value={newOperator}
                    onChange={(e) => setNewOperator(e.target.value as any)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-mono"
                  >
                    <option value=">">&gt; Greater Than</option>
                    <option value=">=">&gt;= Greater Than or Equal</option>
                    <option value="<">&lt; Less Than</option>
                    <option value="==">== Equal To</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Threshold Value
                  </label>
                  {newMetric === 'quarantineStatus' ? (
                    <select
                      value={newThreshold}
                      onChange={(e) => setNewThreshold(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                    >
                      <option value="warning">warning</option>
                      <option value="quarantined">quarantined</option>
                      <option value="online">online</option>
                    </select>
                  ) : (
                    <input
                      type="number"
                      required
                      min={0}
                      max={newMetric === 'anomalyScore' || newMetric === 'cpuUsage' ? 100 : 50}
                      value={newThreshold}
                      onChange={(e) => setNewThreshold(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 font-mono focus:outline-none focus:border-cyan-500"
                    />
                  )}
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Target EDR Sensor Host
                  </label>
                  <select
                    value={newTargetSensor}
                    onChange={(e) => setNewTargetSensor(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-mono"
                  >
                    <option value="ALL_HOSTS">ALL_HOSTS (Fleetwide Condition)</option>
                    {effectiveSensors.map(sensor => (
                      <option key={sensor.id} value={sensor.hostname}>
                        {sensor.hostname} ({sensor.ip} - {sensor.os})
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Associated Firewall Node
                  </label>
                  <select
                    value={newAssociatedFw}
                    onChange={(e) => setNewAssociatedFw(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-mono"
                  >
                    {firewalls.map(fw => (
                      <option key={fw.id} value={fw.id}>
                        {fw.name} ({fw.type})
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Target Firewall Zone
                  </label>
                  <select
                    value={newZone}
                    onChange={(e) => setNewZone(e.target.value as any)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="Internal LAN">Internal LAN</option>
                    <option value="DMZ">DMZ</option>
                    <option value="OT SCADA Purdue Level 2">OT SCADA Purdue Level 2</option>
                    <option value="Cloud VPC">Cloud VPC</option>
                    <option value="Core Ingress">Core Ingress</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Restrictive Action
                  </label>
                  <select
                    value={newAction}
                    onChange={(e) => setNewAction(e.target.value as any)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="BLOCK_IP_TABLE">BLOCK_IP_TABLE (Add to Kernel Blacklist)</option>
                    <option value="RATE_LIMIT_ZONE">RATE_LIMIT_ZONE (Throttle via dummynet/token bucket)</option>
                    <option value="PORT_ISOLATION">PORT_ISOLATION (Sever lateral SMB, RDP, Modbus)</option>
                    <option value="ENFORCE_PQC_ENCLAVE">ENFORCE_PQC_ENCLAVE (Force Kyber-1024 tunnel)</option>
                  </select>
                </div>
              </div>

              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-400">
                <span className="text-[10px] text-cyan-400 block font-bold mb-1">LOGIC SUMMARY</span>
                IF host (<span className="text-slate-200">{newTargetSensor}</span>) matches <span className="text-amber-300">{newMetric} {newOperator} {newThreshold}</span>,
                THEN automatically apply <span className="text-cyan-300">{newAction}</span> to zone <span className="text-emerald-300">"{newZone}"</span> on firewall node <span className="text-slate-200">{newAssociatedFw}</span>.
              </div>

              <div className="flex items-center justify-end gap-3 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsCreateModalOpen(false)}
                  className="px-4 py-2 text-xs font-medium text-slate-400 hover:text-slate-200"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-bold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm transition-colors"
                >
                  Create & Arm Rule
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
