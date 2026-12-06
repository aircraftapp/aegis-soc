import { formatZuluTime } from '../utils/zuluTime';

export type HaSubsystemId =
  | 'mariadb_galera'
  | 'rabbitmq_quorum'
  | 'pacemaker_vip'
  | 'ovn_raft_db';

export type HaAlertSeverity = 'CRITICAL' | 'WARNING' | 'RESOLVED';

export interface HaControllerSubsystem {
  id: HaSubsystemId;
  name: string;
  clusterRole: string;
  nodesOnline: number;
  nodesTotal: number;
  quorumMinimum: number;
  leaderNode: string;
  replicationMetricLabel: string;
  replicationMetricValue: string;
  status: 'HEALTHY' | 'DEGRADED' | 'QUORUM_LOST';
  faultReason: string | null;
  impactedApis: string[];
  remediationCli: string;
  lastHeartbeatZ: string;
}

export interface OpenStackHaAlert {
  id: string;
  subsystemId: HaSubsystemId;
  subsystemName: string;
  severity: HaAlertSeverity;
  title: string;
  detail: string;
  impactedApis: string[];
  remediationCli: string;
  triggeredAtZ: string;
  acknowledged: boolean;
  dismissedBanner: boolean;
}

export interface OpenStackHaSnapshot {
  subsystems: HaControllerSubsystem[];
  alerts: OpenStackHaAlert[];
  lastEvaluatedZ: string;
  overallState: 'HA_NOMINAL' | 'HA_DEGRADED' | 'QUORUM_CRITICAL';
}

type HaSubscriber = (snapshot: OpenStackHaSnapshot) => void;

const INITIAL_SUBSYSTEMS: HaControllerSubsystem[] = [
  {
    id: 'mariadb_galera',
    name: 'MariaDB Galera Cluster',
    clusterRole: 'Keystone · Nova · Neutron · Cinder State DB',
    nodesOnline: 3,
    nodesTotal: 3,
    quorumMinimum: 2,
    leaderNode: 'ctrl-01.eu-par (Primary)',
    replicationMetricLabel: 'wsrep_flow_control_paused',
    replicationMetricValue: '0.002 (Synced)',
    status: 'HEALTHY',
    faultReason: null,
    impactedApis: ['Keystone v3', 'Nova API', 'Neutron Server', 'Cinder Scheduler'],
    remediationCli:
      'mysql -e "SHOW STATUS LIKE \'wsrep_cluster%\';" && pcs resource cleanup galera-bundle',
    lastHeartbeatZ: formatZuluTime(),
  },
  {
    id: 'rabbitmq_quorum',
    name: 'RabbitMQ Quorum Broker',
    clusterRole: 'AMQP RPC Bus (Nova / Neutron / Cinder)',
    nodesOnline: 3,
    nodesTotal: 3,
    quorumMinimum: 2,
    leaderNode: 'rabbit@ctrl-02.eu-par',
    replicationMetricLabel: 'Partitions / Ready Queue',
    replicationMetricValue: '0 partitions · 14 msgs',
    status: 'HEALTHY',
    faultReason: null,
    impactedApis: ['Nova Compute RPC', 'Neutron L3/OVN Agent', 'Cinder Volume RPC'],
    remediationCli:
      'rabbitmqctl cluster_status && rabbitmqctl list_queues name type state messages_unacknowledged',
    lastHeartbeatZ: formatZuluTime(),
  },
  {
    id: 'pacemaker_vip',
    name: 'Pacemaker / Corosync & HAProxy VIP',
    clusterRole: 'Control-Plane Floating VIP & STONITH Fencing',
    nodesOnline: 3,
    nodesTotal: 3,
    quorumMinimum: 2,
    leaderNode: 'ctrl-01.eu-par (DC)',
    replicationMetricLabel: 'Corosync Ring / VIP',
    replicationMetricValue: '2 Rings Up · 10.240.0.10',
    status: 'HEALTHY',
    faultReason: null,
    impactedApis: ['Public API VIP', 'Internal Admin VIP', 'Keystone Token Endpoint'],
    remediationCli: 'pcs status corosync && pcs stonith status && crm_mon -1',
    lastHeartbeatZ: formatZuluTime(),
  },
  {
    id: 'ovn_raft_db',
    name: 'OVN Northbound / Southbound Raft',
    clusterRole: 'Distributed Virtual Network Consensus DB',
    nodesOnline: 3,
    nodesTotal: 3,
    quorumMinimum: 2,
    leaderNode: 'ctrl-03.eu-par (Term 14)',
    replicationMetricLabel: 'Raft Commit Lag',
    replicationMetricValue: '1.4 ms · 0 uncommitted',
    status: 'HEALTHY',
    faultReason: null,
    impactedApis: ['Neutron OVN ML2', 'Security Group Flows', 'Tenant Router NAT'],
    remediationCli:
      'ovs-appctl -t /var/run/ovn/ovnnb_db.ctl cluster/status OVN_Northbound',
    lastHeartbeatZ: formatZuluTime(),
  },
];

class OpenStackHaAlertService {
  private subsystems: HaControllerSubsystem[] = INITIAL_SUBSYSTEMS.map((s) => ({ ...s }));
  private alerts: OpenStackHaAlert[] = [];
  private subscribers = new Set<HaSubscriber>();
  private lastEvaluatedZ: string = formatZuluTime();

  private computeOverallState(): OpenStackHaSnapshot['overallState'] {
    if (this.subsystems.some((s) => s.status === 'QUORUM_LOST')) return 'QUORUM_CRITICAL';
    if (this.subsystems.some((s) => s.status === 'DEGRADED')) return 'HA_DEGRADED';
    return 'HA_NOMINAL';
  }

  public getSnapshot(): OpenStackHaSnapshot {
    return {
      subsystems: this.subsystems.map((s) => ({ ...s })),
      alerts: this.alerts.map((a) => ({ ...a })),
      lastEvaluatedZ: this.lastEvaluatedZ,
      overallState: this.computeOverallState(),
    };
  }

  public subscribe(listener: HaSubscriber): () => void {
    this.subscribers.add(listener);
    listener(this.getSnapshot());
    return () => {
      this.subscribers.delete(listener);
    };
  }

  private emit(): void {
    this.lastEvaluatedZ = formatZuluTime();
    const snap = this.getSnapshot();
    this.subscribers.forEach((fn) => fn(snap));
  }

  public heartbeatTick(): void {
    const nowZ = formatZuluTime();
    this.subsystems = this.subsystems.map((sub) => {
      if (sub.status !== 'HEALTHY') {
        return { ...sub, lastHeartbeatZ: nowZ };
      }
      if (sub.id === 'mariadb_galera') {
        const fc = (0.001 + Math.random() * 0.004).toFixed(3);
        return {
          ...sub,
          replicationMetricValue: `${fc} (Synced)`,
          lastHeartbeatZ: nowZ,
        };
      }
      if (sub.id === 'rabbitmq_quorum') {
        const msgs = Math.round(8 + Math.random() * 22);
        return {
          ...sub,
          replicationMetricValue: `0 partitions · ${msgs} msgs`,
          lastHeartbeatZ: nowZ,
        };
      }
      if (sub.id === 'ovn_raft_db') {
        const lag = (1.1 + Math.random() * 0.8).toFixed(1);
        return {
          ...sub,
          replicationMetricValue: `${lag} ms · 0 uncommitted`,
          lastHeartbeatZ: nowZ,
        };
      }
      return { ...sub, lastHeartbeatZ: nowZ };
    });
    this.emit();
  }

  public injectFault(
    faultType:
      | 'galera_quorum_loss'
      | 'rabbitmq_split_brain'
      | 'pacemaker_node_loss'
      | 'ovn_raft_degraded'
  ): void {
    const nowZ = formatZuluTime();

    if (faultType === 'galera_quorum_loss') {
      this.subsystems = this.subsystems.map((s) =>
        s.id === 'mariadb_galera'
          ? {
              ...s,
              nodesOnline: 1,
              leaderNode: 'ctrl-01.eu-par (Non-Primary)',
              replicationMetricValue: 'wsrep_cluster_status=Non-Primary',
              status: 'QUORUM_LOST',
              faultReason:
                'MariaDB Galera lost quorum (1/3 nodes online; ctrl-02 & ctrl-03 unreachable). Cluster entered Non-Primary read-only lock to prevent split-brain.',
              remediationCli:
                'pcs resource cleanup galera-bundle && mysql -e "SET GLOBAL wsrep_provider_options=\'pc.bootstrap=YES\';"',
              lastHeartbeatZ: nowZ,
            }
          : s
      );
      this.pushAlert({
        subsystemId: 'mariadb_galera',
        subsystemName: 'MariaDB Galera Cluster',
        severity: 'CRITICAL',
        title: 'MariaDB Galera Quorum Loss (1/3 Online · Non-Primary)',
        detail:
          'Controller DB redundancy dropped below quorum threshold (2/3). Keystone token issuance, Nova scheduling, and Neutron port commits are blocked until primary component recovery.',
        impactedApis: ['Keystone v3', 'Nova API', 'Neutron Server', 'Cinder Scheduler'],
        remediationCli:
          'pcs resource cleanup galera-bundle && mysql -e "SET GLOBAL wsrep_provider_options=\'pc.bootstrap=YES\';"',
      });
    } else if (faultType === 'rabbitmq_split_brain') {
      this.subsystems = this.subsystems.map((s) =>
        s.id === 'rabbitmq_quorum'
          ? {
              ...s,
              nodesOnline: 2,
              leaderNode: 'rabbit@ctrl-02.eu-par (Partitioned)',
              replicationMetricValue: '1 partition · 4,820 unacked msgs',
              status: 'DEGRADED',
              faultReason:
                'RabbitMQ network partition detected isolating rabbit@ctrl-03. AMQP RPC queue depth climbing across Nova & Neutron agents.',
              remediationCli:
                'rabbitmqctl forget_cluster_node rabbit@ctrl-03 && rabbitmq-queues rebalance all',
              lastHeartbeatZ: nowZ,
            }
          : s
      );
      this.pushAlert({
        subsystemId: 'rabbitmq_quorum',
        subsystemName: 'RabbitMQ Quorum Broker',
        severity: 'CRITICAL',
        title: 'RabbitMQ Cluster Instability & AMQP Partition Detected',
        detail:
          'Controller broker redundancy dropped to 2/3 with an active partition on rabbit@ctrl-03 and 4,820 unacknowledged RPC messages queuing across Nova/Neutron conductors.',
        impactedApis: ['Nova Compute RPC', 'Neutron L3/OVN Agent', 'Cinder Volume RPC'],
        remediationCli:
          'rabbitmqctl forget_cluster_node rabbit@ctrl-03 && rabbitmq-queues rebalance all',
      });
    } else if (faultType === 'pacemaker_node_loss') {
      this.subsystems = this.subsystems.map((s) =>
        s.id === 'pacemaker_vip'
          ? {
              ...s,
              nodesOnline: 2,
              leaderNode: 'ctrl-02.eu-par (Failover DC)',
              replicationMetricValue: 'Ring 1 Degraded · VIP Failed Over',
              status: 'DEGRADED',
              faultReason:
                'Controller ctrl-01 fenced by STONITH IPMI after Corosync token timeout. Floating API VIP migrated to ctrl-02 (N+0 redundancy remaining).',
              remediationCli:
                'pcs status && pcs node unstandby ctrl-01.eu-par && pcs resource move vip-api-public',
              lastHeartbeatZ: nowZ,
            }
          : s
      );
      this.pushAlert({
        subsystemId: 'pacemaker_vip',
        subsystemName: 'Pacemaker / Corosync & HAProxy VIP',
        severity: 'WARNING',
        title: 'Controller Redundancy Degraded — Pacemaker VIP Failover (2/3)',
        detail:
          'ctrl-01 was fenced via IPMI STONITH; floating VIP 10.240.0.10 failed over to ctrl-02. Cluster now runs at minimum quorum margin (1 additional node loss will halt control plane).',
        impactedApis: ['Public API VIP', 'Internal Admin VIP', 'Keystone Token Endpoint'],
        remediationCli:
          'pcs status && pcs node unstandby ctrl-01.eu-par && pcs resource move vip-api-public',
      });
    } else if (faultType === 'ovn_raft_degraded') {
      this.subsystems = this.subsystems.map((s) =>
        s.id === 'ovn_raft_db'
          ? {
              ...s,
              nodesOnline: 2,
              leaderNode: 'ctrl-03.eu-par (Term 15 · Election)',
              replicationMetricValue: '38.4 ms lag · 1 follower down',
              status: 'DEGRADED',
              faultReason:
                'OVN Southbound Raft follower on ctrl-02 fell behind snapshot index; virtual network flow convergence latency elevated.',
              remediationCli:
                'ovs-appctl -t /var/run/ovn/ovnsb_db.ctl cluster/kick OVN_Southbound ctrl-02',
              lastHeartbeatZ: nowZ,
            }
          : s
      );
      this.pushAlert({
        subsystemId: 'ovn_raft_db',
        subsystemName: 'OVN Northbound / Southbound Raft',
        severity: 'WARNING',
        title: 'OVN Raft Redundancy Drop (2/3 Followers Synced)',
        detail:
          'OVN Southbound Raft follower ctrl-02 stopped replicating flow rules. Zero-trust security group updates now rely on a single remaining quorum margin.',
        impactedApis: ['Neutron OVN ML2', 'Security Group Flows', 'Tenant Router NAT'],
        remediationCli:
          'ovs-appctl -t /var/run/ovn/ovnsb_db.ctl cluster/kick OVN_Southbound ctrl-02',
      });
    }

    this.emit();
  }

  private pushAlert(
    payload: Omit<OpenStackHaAlert, 'id' | 'triggeredAtZ' | 'acknowledged' | 'dismissedBanner'>
  ): void {
    const alert: OpenStackHaAlert = {
      ...payload,
      id: `HA-${Date.now().toString(36).toUpperCase()}-${Math.floor(Math.random() * 90 + 10)}`,
      triggeredAtZ: formatZuluTime(),
      acknowledged: false,
      dismissedBanner: false,
    };
    this.alerts = [alert, ...this.alerts].slice(0, 18);
  }

  public acknowledgeAlert(alertId: string): void {
    this.alerts = this.alerts.map((a) =>
      a.id === alertId ? { ...a, acknowledged: true } : a
    );
    this.emit();
  }

  public dismissBanner(alertId: string): void {
    this.alerts = this.alerts.map((a) =>
      a.id === alertId ? { ...a, dismissedBanner: true, acknowledged: true } : a
    );
    this.emit();
  }

  public remediateSubsystem(subsystemId: HaSubsystemId): void {
    const baseline = INITIAL_SUBSYSTEMS.find((s) => s.id === subsystemId);
    if (!baseline) return;
    const nowZ = formatZuluTime();

    this.subsystems = this.subsystems.map((s) =>
      s.id === subsystemId
        ? {
            ...baseline,
            lastHeartbeatZ: nowZ,
          }
        : s
    );

    this.alerts = this.alerts.map((a) =>
      a.subsystemId === subsystemId
        ? { ...a, acknowledged: true, dismissedBanner: true }
        : a
    );

    this.pushAlert({
      subsystemId,
      subsystemName: baseline.name,
      severity: 'RESOLVED',
      title: `${baseline.name} Quorum Restored (${baseline.nodesTotal}/${baseline.nodesTotal} Synced)`,
      detail: `Automated HA recovery playbook reconciled cluster membership and cleared quorum lock on ${baseline.name}.`,
      impactedApis: baseline.impactedApis,
      remediationCli: baseline.remediationCli,
    });
    // Resolved entries do not need to pop an intrusive red alert banner
    if (this.alerts[0]) {
      this.alerts[0].dismissedBanner = true;
      this.alerts[0].acknowledged = true;
    }

    this.emit();
  }

  public remediateAll(): void {
    const nowZ = formatZuluTime();
    const hadFaults = this.subsystems.some((s) => s.status !== 'HEALTHY');
    this.subsystems = INITIAL_SUBSYSTEMS.map((s) => ({
      ...s,
      lastHeartbeatZ: nowZ,
    }));
    this.alerts = this.alerts.map((a) => ({
      ...a,
      acknowledged: true,
      dismissedBanner: true,
    }));
    if (hadFaults) {
      this.pushAlert({
        subsystemId: 'mariadb_galera',
        subsystemName: 'OpenStack HA Control Plane',
        severity: 'RESOLVED',
        title: 'Full 3-Node Controller Redundancy Restored',
        detail:
          'MariaDB Galera, RabbitMQ Quorum, Pacemaker VIP, and OVN Raft consensus clusters are all verified at 3/3 active quorum.',
        impactedApis: ['Keystone v3', 'Nova API', 'Neutron Server', 'Cinder Scheduler'],
        remediationCli: 'pcs status && rabbitmqctl cluster_status',
      });
      if (this.alerts[0]) {
        this.alerts[0].dismissedBanner = true;
        this.alerts[0].acknowledged = true;
      }
    }
    this.emit();
  }
}

export const openstackHaAlertService = new OpenStackHaAlertService();
