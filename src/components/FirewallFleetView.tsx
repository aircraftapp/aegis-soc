import React, { useState, useMemo, useEffect, useRef, useCallback } from 'react';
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
} from 'lucide-react';
import { FirewallNode, FirewallType, EdrSensor, AdaptiveFirewallRule } from '../types/security';
import { NsxControlPlanePanel, NsxFleetSyncSummary } from './NsxControlPlanePanel';
import { AsnGeofencingPolicyPanel } from './AsnGeofencingPolicyPanel';
import { EbpfBsdOpenBgpdReplacementHub } from './EbpfBsdOpenBgpdReplacementHub';
import { RpkiRouteMapRejectionRequest } from './RpkiHijackAlertCenter';
import { FirewallRuleUsageChart, RuleSyncStatus } from './FirewallRuleUsageChart';
import { OpenBsdCarpHaPanel } from './OpenBsdCarpHaPanel';
import { Bsd2026FleetTemplatesPanel } from './Bsd2026FleetTemplatesPanel';
import { useI18n } from '../i18n/translations';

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
}) => {
  const { t } = useI18n();
  // View mode switcher: 'nodes' | 'asn_geofencing' | 'oss_ebpf_bsd' | 'bsd_2026_templates' | 'adaptive' | 'nsx'
  const [viewMode, setViewMode] = useState<
    'nodes' | 'asn_geofencing' | 'oss_ebpf_bsd' | 'bsd_2026_templates' | 'adaptive' | 'nsx'
  >('nodes');
  const [filterType, setFilterType] = useState<string>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [newIpInput, setNewIpInput] = useState('198.51.100.187');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [cliOutput, setCliOutput] = useState<string | null>(null);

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

  const isAnyNodeSyncing = useMemo(
    () =>
      Object.values(nodeSyncStates).some((s) => s.state === 'syncing') ||
      nsxAviSyncState.status === 'syncing',
    [nodeSyncStates, nsxAviSyncState.status]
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

  const activeFw = firewalls.find(f => f.id === selectedFwId) || firewalls[0];

  const filteredFws = firewalls.filter(f => {
    const matchesType = filterType === 'all' 
      ? true 
      : filterType === 'sovereign_eu'
        ? ['stormshield_sns', 'opnsense', 'cilium_tetragon'].includes(f.type)
        : filterType === 'nsx_sdn'
          ? ['vmware_nsxt', 'vmware_nsx_advanced'].includes(f.type)
          : filterType === 'commercial' 
            ? ['palo_alto', 'fortinet', 'cisco_firepower', 'checkpoint_quantum'].includes(f.type)
            : f.type === filterType;
    const query = searchTerm.trim().toLowerCase();
    const platformLabel = f.type.replace(/_/g, ' ').toLowerCase();
    const matchesSearch =
      !query ||
      f.name.toLowerCase().includes(query) ||
      f.type.toLowerCase().includes(query) ||
      platformLabel.includes(query) ||
      f.osVersion.toLowerCase().includes(query) ||
      f.ip.toLowerCase().includes(query) ||
      f.location.toLowerCase().includes(query);
    return matchesType && matchesSearch;
  });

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
        /* STANDARD FLEET NODES & TABLES VIEW */
        <>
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
                All Platforms ({firewalls.length})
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
                  aria-label="Filter active firewall fleet nodes by name, platform, or IP address"
                  placeholder="Search by name, platform, or IP..."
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
                {filteredFws.length}/{firewalls.length}
              </span>
              <button
                type="button"
                onClick={triggerFleetRuleSync}
                className="px-3 py-1.5 text-xs font-medium text-cyan-300 bg-slate-950 hover:bg-slate-800 border border-slate-700 hover:border-cyan-600/60 rounded-lg inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                title="Re-synchronize firewall rule policies across all fleet nodes"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isAnyNodeSyncing ? 'animate-spin text-cyan-400' : ''}`} />
                <span>{isAnyNodeSyncing ? 'Syncing Fleet…' : 'Sync All Rules'}</span>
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

          {/* Main Grid: Left List + Right Detailed Workspace */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Left Column: Firewall Cards */}
            <div className="lg:col-span-5 space-y-3">
              {filteredFws.length === 0 ? (
                <div className="p-6 rounded-xl bg-slate-900 border border-slate-800 text-center space-y-2">
                  <div className="text-sm font-semibold text-slate-200">
                    No firewall nodes match your filter
                  </div>
                  <p className="text-xs text-slate-400">
                    Search by node name, platform (OpenBSD PF, FreeBSD IPFW, Linux nftables, NSX, Palo Alto), or IP address.
                  </p>
                  <button
                    type="button"
                    onClick={() => {
                      setSearchTerm('');
                      setFilterType('all');
                    }}
                    className="mt-1 px-3 py-1.5 text-xs font-medium text-cyan-300 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors cursor-pointer"
                  >
                    Reset Search &amp; Platform Filters
                  </button>
                </div>
              ) : filteredFws.map((fw) => {
                const isSelected = fw.id === activeFw.id;
                const syncMeta = nodeSyncStates[fw.id] ?? {
                  state: 'synced' as RuleSyncStatus,
                  lastSyncedAt: 'Just synced',
                  latencyMs: 3,
                };
                return (
                  <div
                    key={fw.id}
                    onClick={() => onSelectFw(fw.id)}
                    className={`fw-fleet-card p-4 rounded-xl border cursor-pointer ${
                      isSelected
                        ? 'bg-slate-850 border-cyan-500/80 shadow-md shadow-cyan-950/25'
                        : 'bg-slate-900/85 border-slate-800 hover:bg-slate-900'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="space-y-1 min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span
                            className={`w-2 h-2 rounded-full shrink-0 ${
                              fw.status === 'enforcing'
                                ? 'bg-emerald-400 conn-indicator-nominal'
                                : fw.status === 'monitoring'
                                  ? 'bg-cyan-400 conn-indicator-cyan'
                                  : 'bg-amber-400 conn-indicator-warning'
                            }`}
                            title={`Link status: ${fw.status}`}
                          />
                          <span className="font-bold text-sm text-slate-100 truncate">{fw.name}</span>
                          <button
                            key={`${fw.id}-badge-${syncMeta.state}`}
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              triggerNodeRuleSync(fw.id);
                            }}
                            title={`Rule Sync: ${syncMeta.state.toUpperCase()} (${syncMeta.lastSyncedAt}) — click to re-sync`}
                            className={`fw-sync-badge inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[10px] font-mono font-semibold whitespace-nowrap shrink-0 cursor-pointer ${
                              syncMeta.state === 'syncing'
                                ? 'fw-sync-badge-syncing bg-cyan-950/70 text-cyan-300 border-cyan-700'
                                : syncMeta.state === 'drift'
                                  ? 'fw-sync-badge-drift bg-amber-950/60 text-amber-300 border-amber-700'
                                  : 'fw-sync-badge-synced bg-emerald-950/60 text-emerald-300 border-emerald-800'
                            }`}
                          >
                            {syncMeta.state === 'syncing' ? (
                              <RefreshCw className="w-2.5 h-2.5 animate-spin" />
                            ) : syncMeta.state === 'drift' ? (
                              <AlertTriangle className="w-2.5 h-2.5" />
                            ) : (
                              <CheckCircle2 className="w-2.5 h-2.5" />
                            )}
                            <span>
                              {syncMeta.state === 'syncing'
                                ? 'Syncing…'
                                : syncMeta.state === 'drift'
                                  ? 'Policy Drift'
                                  : 'Rules Synced'}
                            </span>
                          </button>
                        </div>
                        <div className="text-xs font-mono text-slate-400 flex items-center gap-2">
                          <span>{fw.ip}</span>
                          <span>·</span>
                          <span className="truncate">{fw.location}</span>
                        </div>
                      </div>

                      <div className="text-right shrink-0">
                        <span className="text-[11px] font-mono font-semibold text-cyan-300">
                          {fw.type.replace(/_/g, ' ').toUpperCase()}
                        </span>
                        <div className="text-[11px] font-mono text-slate-400 mt-0.5 tabular-nums">
                          {fw.osVersion}
                        </div>
                      </div>
                    </div>

                    <div className="grid grid-cols-3 gap-2 mt-3 pt-3 border-t border-slate-800/80 text-xs font-mono">
                      <div>
                        <span className="text-[10px] text-slate-500 block">CPU LOAD</span>
                        <span className="font-semibold text-slate-200 tabular-nums">{fw.cpuUsage}%</span>
                      </div>
                      <div>
                        <span className="text-[10px] text-slate-500 block">BLOCKED PKTS</span>
                        <span className="font-semibold text-cyan-400 tabular-nums">{fw.blockedToday.toLocaleString()}</span>
                      </div>
                      <div>
                        <span className="text-[10px] text-slate-500 block">LAST SYNC</span>
                        <span className="font-semibold text-slate-300 tabular-nums">{syncMeta.lastSyncedAt}</span>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Right Column: Active Node Deep Dive & Dynamic Table Management */}
            <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
              {(() => {
                const activeSync = nodeSyncStates[activeFw.id] ?? {
                  state: 'synced' as RuleSyncStatus,
                  lastSyncedAt: 'Just synced',
                  latencyMs: 3,
                };
                return (
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-800">
                    <div>
                      <div className="flex items-center gap-2 flex-wrap">
                        <h2 className="text-base font-bold text-slate-100">{activeFw.name}</h2>
                        <span
                          key={`active-sync-${activeFw.id}-${activeSync.state}`}
                          className={`fw-sync-badge inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded border text-[11px] font-mono font-semibold whitespace-nowrap ${
                            activeSync.state === 'syncing'
                              ? 'fw-sync-badge-syncing bg-cyan-950/70 text-cyan-300 border-cyan-700'
                              : activeSync.state === 'drift'
                                ? 'fw-sync-badge-drift bg-amber-950/60 text-amber-300 border-amber-700'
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
                      <p className="text-xs text-slate-400 font-mono mt-0.5 tabular-nums">
                        Node IP: {activeFw.ip} · Engine: {activeFw.type} · {activeFw.activeRulesCount} active rules · Last sync: {activeSync.lastSyncedAt}
                      </p>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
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

              {/* OpenBSD CARP Virtual IP Sync & Master/Backup Failover Controls */}
              {activeFw.type === 'openbsd_pf' && (
                <OpenBsdCarpHaPanel
                  firewall={activeFw}
                  onEmitCliOutput={(output) => setCliOutput(output)}
                  onTriggerRuleSync={triggerNodeRuleSync}
                />
              )}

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
                        onInjectIpToTable(activeFw.id, targetTable, newIpInput);
                        triggerNodeRuleSync(activeFw.id);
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
                                onRemoveIpFromTable(activeFw.id, t.tableName, ip);
                                triggerNodeRuleSync(activeFw.id);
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
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5 text-cyan-400" />
                    Active Production Configuration ({activeFw.type === 'openbsd_pf' ? 'pf.conf' : activeFw.type === 'freebsd_ipfw' ? 'ipfw.rules' : activeFw.type === 'linux_nftables' ? 'nftables.conf' : activeFw.type === 'stormshield_sns' ? 'Stormshield SNS Policy' : activeFw.type === 'opnsense' ? 'OPNsense REST / PF' : activeFw.type === 'checkpoint_quantum' ? 'Check Point SAM / Gaia' : activeFw.type === 'cilium_tetragon' ? 'CiliumNetworkPolicy YAML' : activeFw.type === 'vmware_nsxt' ? 'NSX-T 4.2 Policy API JSON' : activeFw.type === 'vmware_nsx_advanced' ? 'NSX Advanced ATP / Avi WAF JSON' : 'Security Policy XML'})
                  </span>
                  <button
                    type="button"
                    onClick={() => handleCopy(activeFw.configPreview, 'config')}
                    className="text-xs text-slate-400 hover:text-slate-200 flex items-center gap-1"
                  >
                    {copiedKey === 'config' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    Copy Config
                  </button>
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
              nodeSyncStates={nodeSyncStates}
              onSyncNode={triggerNodeRuleSync}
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
