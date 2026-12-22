import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Cloud,
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
  Server,
  Lock,
  Terminal,
  CheckCircle2,
  FlaskConical,
  ExternalLink,
  Archive,
  Activity,
  Pause,
  Play,
  Copy,
  Check,
  Download,
  Code2,
  Bell,
  BellRing,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import {
  OUTSCALE_API_PROBE_CATALOGUE,
  OutscaleProbeActionId,
  SOVEREIGN_CLOUD_PROVIDERS,
  SovereignApiAuditLog,
  SovereignCloudProviderId,
  SovereignDeploymentUnit,
  SovereignSecurityGroupAudit,
} from '../data/outscaleApiTelemetryData';
import { SOVEREIGN_COMPLIANCE_INTEGRATIONS } from '../data/sovereignComplianceIntegrations';
import { SovereignComplianceEcosystemMatrix } from './SovereignComplianceEcosystemMatrix';
import { PredictiveSlaBreachChart } from './PredictiveSlaBreachChart';
import { CloudZeroTrustBestPracticesPanel } from './CloudZeroTrustBestPracticesPanel';
import { OnPremCloudSecurityConsole } from './OnPremCloudSecurityConsole';

interface CloudSovereignPartnerModuleProps {
  onOpenComplianceArtifacts?: () => void;
}

type TelemetrySubTab =
  | 'fleet'
  | 'security_groups'
  | 'audit_logs'
  | 'outscale_api_explorer'
  | 'compliance_api'
  | 'compliance_ecosystem';

interface PartnerLiveHealth {
  uptimePct: number;
  latencyMs: number;
  degradedWarning: boolean;
  slaUptimePenalty: number;
  lastHeartbeat: string;
}

interface PartnerSlaThresholds {
  minUptimePct: number;
  minCompliancePct: number;
  maxLatencyMs: number;
}

interface SlaAlertNotification {
  id: string;
  providerId: SovereignCloudProviderId;
  providerName: string;
  state: 'ALERT' | 'RESOLVED';
  metricLabel: string;
  observedValue: string;
  thresholdValue: string;
  timestamp: string;
  acknowledged: boolean;
}

const PROVIDER_ORDER: SovereignCloudProviderId[] = [
  'outscale',
  'ovhcloud',
  'otc',
  'openstack_airgap',
  'scaleway',
  'ionis',
  'ionos',
  'google',
  'microsoft',
  'oracle',
];

const CORE_SLA_MONITORED_PARTNERS: SovereignCloudProviderId[] = [
  'outscale',
  'scaleway',
  'ionis',
];

const DEFAULT_SLA_THRESHOLDS: Record<SovereignCloudProviderId, PartnerSlaThresholds> = {
  outscale: { minUptimePct: 99.95, minCompliancePct: 100, maxLatencyMs: 90 },
  ovhcloud: { minUptimePct: 99.95, minCompliancePct: 100, maxLatencyMs: 85 },
  otc: { minUptimePct: 99.95, minCompliancePct: 100, maxLatencyMs: 90 },
  openstack_airgap: { minUptimePct: 99.99, minCompliancePct: 100, maxLatencyMs: 40 },
  scaleway: { minUptimePct: 99.9, minCompliancePct: 100, maxLatencyMs: 95 },
  ionis: { minUptimePct: 99.85, minCompliancePct: 100, maxLatencyMs: 110 },
  ionos: { minUptimePct: 99.9, minCompliancePct: 100, maxLatencyMs: 95 },
  google: { minUptimePct: 99.95, minCompliancePct: 100, maxLatencyMs: 90 },
  microsoft: { minUptimePct: 99.95, minCompliancePct: 100, maxLatencyMs: 90 },
  oracle: { minUptimePct: 99.95, minCompliancePct: 100, maxLatencyMs: 85 },
};

const buildInitialDeployments = (): Record<SovereignCloudProviderId, SovereignDeploymentUnit[]> => ({
  outscale: SOVEREIGN_CLOUD_PROVIDERS.outscale.deployments,
  ovhcloud: SOVEREIGN_CLOUD_PROVIDERS.ovhcloud.deployments,
  otc: SOVEREIGN_CLOUD_PROVIDERS.otc.deployments,
  openstack_airgap: SOVEREIGN_CLOUD_PROVIDERS.openstack_airgap.deployments,
  scaleway: SOVEREIGN_CLOUD_PROVIDERS.scaleway.deployments,
  ionis: SOVEREIGN_CLOUD_PROVIDERS.ionis.deployments,
  ionos: SOVEREIGN_CLOUD_PROVIDERS.ionos.deployments,
  google: SOVEREIGN_CLOUD_PROVIDERS.google.deployments,
  microsoft: SOVEREIGN_CLOUD_PROVIDERS.microsoft.deployments,
  oracle: SOVEREIGN_CLOUD_PROVIDERS.oracle.deployments,
});

const buildInitialSecurityGroups = (): Record<
  SovereignCloudProviderId,
  SovereignSecurityGroupAudit[]
> => ({
  outscale: SOVEREIGN_CLOUD_PROVIDERS.outscale.securityGroups,
  ovhcloud: SOVEREIGN_CLOUD_PROVIDERS.ovhcloud.securityGroups,
  otc: SOVEREIGN_CLOUD_PROVIDERS.otc.securityGroups,
  openstack_airgap: SOVEREIGN_CLOUD_PROVIDERS.openstack_airgap.securityGroups,
  scaleway: SOVEREIGN_CLOUD_PROVIDERS.scaleway.securityGroups,
  ionis: SOVEREIGN_CLOUD_PROVIDERS.ionis.securityGroups,
  ionos: SOVEREIGN_CLOUD_PROVIDERS.ionos.securityGroups,
  google: SOVEREIGN_CLOUD_PROVIDERS.google.securityGroups,
  microsoft: SOVEREIGN_CLOUD_PROVIDERS.microsoft.securityGroups,
  oracle: SOVEREIGN_CLOUD_PROVIDERS.oracle.securityGroups,
});

const buildInitialAuditLogs = (): Record<SovereignCloudProviderId, SovereignApiAuditLog[]> => ({
  outscale: SOVEREIGN_CLOUD_PROVIDERS.outscale.auditLogs,
  ovhcloud: SOVEREIGN_CLOUD_PROVIDERS.ovhcloud.auditLogs,
  otc: SOVEREIGN_CLOUD_PROVIDERS.otc.auditLogs,
  openstack_airgap: SOVEREIGN_CLOUD_PROVIDERS.openstack_airgap.auditLogs,
  scaleway: SOVEREIGN_CLOUD_PROVIDERS.scaleway.auditLogs,
  ionis: SOVEREIGN_CLOUD_PROVIDERS.ionis.auditLogs,
  ionos: SOVEREIGN_CLOUD_PROVIDERS.ionos.auditLogs,
  google: SOVEREIGN_CLOUD_PROVIDERS.google.auditLogs,
  microsoft: SOVEREIGN_CLOUD_PROVIDERS.microsoft.auditLogs,
  oracle: SOVEREIGN_CLOUD_PROVIDERS.oracle.auditLogs,
});

const buildInitialLiveHealth = (): Record<SovereignCloudProviderId, PartnerLiveHealth> => {
  const nowZulu = new Date().toISOString().slice(11, 19) + 'Z';
  return {
    outscale: {
      uptimePct: SOVEREIGN_CLOUD_PROVIDERS.outscale.baselineUptimePct,
      latencyMs: SOVEREIGN_CLOUD_PROVIDERS.outscale.baselineLatencyMs,
      degradedWarning: false,
      slaUptimePenalty: 0,
      lastHeartbeat: nowZulu,
    },
    ovhcloud: {
      uptimePct: SOVEREIGN_CLOUD_PROVIDERS.ovhcloud.baselineUptimePct,
      latencyMs: SOVEREIGN_CLOUD_PROVIDERS.ovhcloud.baselineLatencyMs,
      degradedWarning: false,
      slaUptimePenalty: 0,
      lastHeartbeat: nowZulu,
    },
    otc: {
      uptimePct: SOVEREIGN_CLOUD_PROVIDERS.otc.baselineUptimePct,
      latencyMs: SOVEREIGN_CLOUD_PROVIDERS.otc.baselineLatencyMs,
      degradedWarning: false,
      slaUptimePenalty: 0,
      lastHeartbeat: nowZulu,
    },
    openstack_airgap: {
      uptimePct: SOVEREIGN_CLOUD_PROVIDERS.openstack_airgap.baselineUptimePct,
      latencyMs: SOVEREIGN_CLOUD_PROVIDERS.openstack_airgap.baselineLatencyMs,
      degradedWarning: false,
      slaUptimePenalty: 0,
      lastHeartbeat: nowZulu,
    },
    scaleway: {
      uptimePct: SOVEREIGN_CLOUD_PROVIDERS.scaleway.baselineUptimePct,
      latencyMs: SOVEREIGN_CLOUD_PROVIDERS.scaleway.baselineLatencyMs,
      degradedWarning: false,
      slaUptimePenalty: 0,
      lastHeartbeat: nowZulu,
    },
    ionis: {
      uptimePct: SOVEREIGN_CLOUD_PROVIDERS.ionis.baselineUptimePct,
      latencyMs: SOVEREIGN_CLOUD_PROVIDERS.ionis.baselineLatencyMs,
      degradedWarning: false,
      slaUptimePenalty: 0,
      lastHeartbeat: nowZulu,
    },
    ionos: {
      uptimePct: SOVEREIGN_CLOUD_PROVIDERS.ionos.baselineUptimePct,
      latencyMs: SOVEREIGN_CLOUD_PROVIDERS.ionos.baselineLatencyMs,
      degradedWarning: false,
      slaUptimePenalty: 0,
      lastHeartbeat: nowZulu,
    },
    google: {
      uptimePct: SOVEREIGN_CLOUD_PROVIDERS.google.baselineUptimePct,
      latencyMs: SOVEREIGN_CLOUD_PROVIDERS.google.baselineLatencyMs,
      degradedWarning: false,
      slaUptimePenalty: 0,
      lastHeartbeat: nowZulu,
    },
    microsoft: {
      uptimePct: SOVEREIGN_CLOUD_PROVIDERS.microsoft.baselineUptimePct,
      latencyMs: SOVEREIGN_CLOUD_PROVIDERS.microsoft.baselineLatencyMs,
      degradedWarning: false,
      slaUptimePenalty: 0,
      lastHeartbeat: nowZulu,
    },
    oracle: {
      uptimePct: SOVEREIGN_CLOUD_PROVIDERS.oracle.baselineUptimePct,
      latencyMs: SOVEREIGN_CLOUD_PROVIDERS.oracle.baselineLatencyMs,
      degradedWarning: false,
      slaUptimePenalty: 0,
      lastHeartbeat: nowZulu,
    },
  };
};

export const CloudSovereignPartnerModule: React.FC<CloudSovereignPartnerModuleProps> = ({
  onOpenComplianceArtifacts,
}) => {
  const [selectedProvider, setSelectedProvider] = useState<SovereignCloudProviderId>('outscale');
  const [selectedRegion, setSelectedRegion] = useState<string>('all');
  const [activeSubTab, setActiveSubTab] = useState<TelemetrySubTab>('fleet');

  const [deploymentsByProvider, setDeploymentsByProvider] = useState<
    Record<SovereignCloudProviderId, SovereignDeploymentUnit[]>
  >(buildInitialDeployments);
  const [securityGroupsByProvider, setSecurityGroupsByProvider] = useState<
    Record<SovereignCloudProviderId, SovereignSecurityGroupAudit[]>
  >(buildInitialSecurityGroups);
  const [auditLogsByProvider, setAuditLogsByProvider] = useState<
    Record<SovereignCloudProviderId, SovereignApiAuditLog[]>
  >(buildInitialAuditLogs);

  const [liveHealthByProvider, setLiveHealthByProvider] = useState<
    Record<SovereignCloudProviderId, PartnerLiveHealth>
  >(buildInitialLiveHealth);
  const [isLiveHeartbeatActive, setIsLiveHeartbeatActive] = useState<boolean>(true);
  const [isPolling, setIsPolling] = useState<boolean>(false);
  const [lastSyncedByProvider, setLastSyncedByProvider] = useState<
    Record<SovereignCloudProviderId, string>
  >({
    outscale: '16:28:14Z',
    ovhcloud: '16:28:22Z',
    otc: '16:28:19Z',
    openstack_airgap: '16:28:25Z',
    scaleway: '16:28:04Z',
    ionis: '16:28:11Z',
    ionos: '16:27:49Z',
    google: '16:28:20Z',
    microsoft: '16:28:24Z',
    oracle: '16:28:26Z',
  });
  const [actionFeedback, setActionFeedback] = useState<string | null>(null);
  const [selectedProbeId, setSelectedProbeId] = useState<OutscaleProbeActionId>('ReadVms');
  const [isExecutingProbe, setIsExecutingProbe] = useState<boolean>(false);
  const [lastProbeLatencyMs, setLastProbeLatencyMs] = useState<number>(28);
  const [copiedCli, setCopiedCli] = useState<boolean>(false);
  const [slaThresholdsByProvider, setSlaThresholdsByProvider] = useState<
    Record<SovereignCloudProviderId, PartnerSlaThresholds>
  >(DEFAULT_SLA_THRESHOLDS);
  const [slaNotifications, setSlaNotifications] = useState<SlaAlertNotification[]>([]);
  const [isSlaPanelOpen, setIsSlaPanelOpen] = useState<boolean>(false);
  const prevBreachSignatureRef = useRef<Record<SovereignCloudProviderId, string>>({
    outscale: '',
    ovhcloud: '',
    otc: '',
    openstack_airgap: '',
    scaleway: '',
    ionis: '',
    ionos: '',
    google: '',
    microsoft: '',
    oracle: '',
  });

  // Real-time mock status telemetry probe updating uptime & API RTT across all partners
  const runAllPartnerHealthProbe = () => {
    const stamp = new Date().toISOString().slice(11, 19) + ' UTC';
    setLiveHealthByProvider((prev) => {
      const next = { ...prev };
      for (const id of PROVIDER_ORDER) {
        const base = SOVEREIGN_CLOUD_PROVIDERS[id];
        const current = prev[id];
        const jitter = Math.floor(Math.random() * 7) - 3; // -3 to +3 ms
        const nextLatency = current.degradedWarning
          ? Math.max(125, 148 + jitter * 4)
          : Math.max(11, base.baselineLatencyMs + jitter);
        const uptimeDelta = (current.degradedWarning ? -0.08 : 0) - current.slaUptimePenalty;
        const nextUptime = Number(
          Math.min(99.99, Math.max(98.5, base.baselineUptimePct + uptimeDelta)).toFixed(2)
        );
        next[id] = {
          ...current,
          uptimePct: nextUptime,
          latencyMs: nextLatency,
          lastHeartbeat: stamp,
        };
      }
      return next;
    });
  };

  useEffect(() => {
    if (!isLiveHeartbeatActive) return;
    const timer = window.setInterval(runAllPartnerHealthProbe, 4000);
    return () => window.clearInterval(timer);
  }, [isLiveHeartbeatActive]);

  const providerMeta = SOVEREIGN_CLOUD_PROVIDERS[selectedProvider];
  const deployments = deploymentsByProvider[selectedProvider];
  const securityGroups = securityGroupsByProvider[selectedProvider];
  const auditLogs = auditLogsByProvider[selectedProvider];
  const lastSyncedAt = lastSyncedByProvider[selectedProvider];

  // Computed real-time health snapshot per partner (evaluating uptime, security compliance & API RTT vs SLA thresholds)
  const partnerHealthSummaries = useMemo(() => {
    return PROVIDER_ORDER.map((id) => {
      const meta = SOVEREIGN_CLOUD_PROVIDERS[id];
      const deps = deploymentsByProvider[id];
      const sgs = securityGroupsByProvider[id];
      const live = liveHealthByProvider[id];
      const sla = slaThresholdsByProvider[id];

      const healthyUnits = deps.filter((d) => d.lbuHealthState === 'UP').length;
      const driftUnits = deps.filter((d) => d.secNumCloudStatus === 'DRIFT_ALERT').length;
      const sgViolations = sgs.filter((sg) => sg.status === 'VIOLATION').length;
      const totalChecks = deps.length + sgs.length;
      const compliancePct =
        totalChecks > 0
          ? Math.round(((totalChecks - driftUnits - sgViolations) / totalChecks) * 100)
          : 100;

      const effectiveUptime =
        driftUnits > 0 || sgViolations > 0
          ? Number(Math.max(98.5, live.uptimePct - 0.14).toFixed(2))
          : live.uptimePct;

      const uptimeBreached = effectiveUptime < sla.minUptimePct;
      const complianceBreached = compliancePct < sla.minCompliancePct;
      const latencyBreached = live.latencyMs > sla.maxLatencyMs;

      const breachDetails: Array<{ metricLabel: string; observed: string; threshold: string }> = [];
      if (uptimeBreached) {
        breachDetails.push({
          metricLabel: 'Uptime SLA Drift',
          observed: `${effectiveUptime.toFixed(2)}%`,
          threshold: `>= ${sla.minUptimePct.toFixed(2)}%`,
        });
      }
      if (complianceBreached) {
        breachDetails.push({
          metricLabel: 'Security Telemetry Drift',
          observed: `${compliancePct}%`,
          threshold: `>= ${sla.minCompliancePct}%`,
        });
      }
      if (latencyBreached) {
        breachDetails.push({
          metricLabel: 'API Latency SLA Breach',
          observed: `${live.latencyMs} ms`,
          threshold: `<= ${sla.maxLatencyMs} ms`,
        });
      }

      const isAlertState = breachDetails.length > 0;
      const status: 'healthy' | 'warning' | 'alert' = isAlertState
        ? 'alert'
        : live.degradedWarning || healthyUnits < deps.length
          ? 'warning'
          : 'healthy';

      const statusLabel =
        status === 'alert'
          ? 'ALERT'
          : status === 'warning'
            ? 'Latency Warning'
            : 'Operational';

      return {
        id,
        shortName: meta.shortName,
        slaTier: meta.slaTier,
        status,
        statusLabel,
        isAlertState,
        uptimeBreached,
        complianceBreached,
        latencyBreached,
        breachDetails,
        sla,
        uptimePct: effectiveUptime,
        compliancePct,
        latencyMs: live.latencyMs,
        healthyUnits,
        totalUnits: deps.length,
        lastHeartbeat: live.lastHeartbeat,
      };
    });
  }, [
    deploymentsByProvider,
    securityGroupsByProvider,
    liveHealthByProvider,
    slaThresholdsByProvider,
  ]);

  // Real-time SLA Notification Engine: dispatches ALERT or RESOLVED notifications on threshold transitions
  useEffect(() => {
    const nowStamp = new Date().toISOString().slice(11, 19) + ' UTC';
    const newEntries: SlaAlertNotification[] = [];
    const resolvedPartnerIds: SovereignCloudProviderId[] = [];

    for (const partner of partnerHealthSummaries) {
      const signature = partner.breachDetails
        .map((b) => `${b.metricLabel}:${b.threshold}`)
        .join('|');
      const prevSig = prevBreachSignatureRef.current[partner.id] || '';

      if (signature !== prevSig) {
        if (signature) {
          partner.breachDetails.forEach((breach, idx) => {
            newEntries.push({
              id: `sla-${partner.id}-${Date.now()}-${idx}`,
              providerId: partner.id,
              providerName: partner.shortName,
              state: 'ALERT',
              metricLabel: breach.metricLabel,
              observedValue: breach.observed,
              thresholdValue: breach.threshold,
              timestamp: nowStamp,
              acknowledged: false,
            });
          });
        } else if (prevSig) {
          resolvedPartnerIds.push(partner.id);
          newEntries.push({
            id: `sla-res-${partner.id}-${Date.now()}`,
            providerId: partner.id,
            providerName: partner.shortName,
            state: 'RESOLVED',
            metricLabel: 'SLA Telemetry Restored',
            observedValue: `${partner.uptimePct.toFixed(2)}% · ${partner.compliancePct}% · ${partner.latencyMs} ms`,
            thresholdValue: 'Within SLA',
            timestamp: nowStamp,
            acknowledged: true,
          });
        }
        prevBreachSignatureRef.current[partner.id] = signature;
      }
    }

    if (newEntries.length > 0) {
      setSlaNotifications((prev) => {
        const updatedPrev =
          resolvedPartnerIds.length > 0
            ? prev.map((n) =>
                resolvedPartnerIds.includes(n.providerId) && n.state === 'ALERT'
                  ? { ...n, acknowledged: true }
                  : n
              )
            : prev;
        return [...newEntries, ...updatedPrev].slice(0, 24);
      });
    }
  }, [partnerHealthSummaries]);

  const activeAlertPartners = useMemo(
    () => partnerHealthSummaries.filter((p) => p.isAlertState),
    [partnerHealthSummaries]
  );

  const unacknowledgedAlertCount = useMemo(
    () => slaNotifications.filter((n) => n.state === 'ALERT' && !n.acknowledged).length,
    [slaNotifications]
  );

  const operationalPartnerCount = partnerHealthSummaries.filter(
    (p) => p.status === 'healthy'
  ).length;

  const handleSelectProvider = (providerId: SovereignCloudProviderId) => {
    setSelectedProvider(providerId);
    setSelectedRegion('all');
    if (providerId !== 'outscale' && activeSubTab === 'outscale_api_explorer') {
      setActiveSubTab('fleet');
    }
    setActionFeedback(null);
  };

  const visibleDeployments = useMemo(
    () =>
      selectedRegion === 'all'
        ? deployments
        : deployments.filter((d) => d.region === selectedRegion),
    [deployments, selectedRegion]
  );

  const visibleSecurityGroups = useMemo(
    () =>
      selectedRegion === 'all'
        ? securityGroups
        : securityGroups.filter((sg) => sg.region === selectedRegion),
    [securityGroups, selectedRegion]
  );

  const visibleLogs = useMemo(
    () =>
      selectedRegion === 'all'
        ? auditLogs
        : auditLogs.filter((log) => log.region === selectedRegion),
    [auditLogs, selectedRegion]
  );

  const metrics = useMemo(() => {
    const healthyCount = visibleDeployments.filter((d) => d.lbuHealthState === 'UP').length;
    const iaasOrMetalCount = visibleDeployments.filter(
      (d) => d.layer === 'IaaS VM' || d.layer === 'Bare Metal / Dedicated'
    ).length;
    const paasCount = visibleDeployments.filter((d) => d.layer === 'PaaS K8s Cluster').length;
    const sgViolations = visibleSecurityGroups.filter((sg) => sg.status === 'VIOLATION').length;
    const driftUnits = visibleDeployments.filter((d) => d.secNumCloudStatus === 'DRIFT_ALERT').length;
    const totalChecks = visibleDeployments.length + visibleSecurityGroups.length;
    const compliantChecks = totalChecks - sgViolations - driftUnits;
    const compliancePct = totalChecks > 0 ? Math.round((compliantChecks / totalChecks) * 100) : 100;

    return {
      healthyCount,
      totalUnits: visibleDeployments.length,
      iaasOrMetalCount,
      paasCount,
      sgViolations,
      driftUnits,
      compliancePct,
    };
  }, [visibleDeployments, visibleSecurityGroups]);

  const showFeedback = (msg: string) => {
    setActionFeedback(msg);
    setTimeout(() => {
      setActionFeedback((prev) => (prev === msg ? null : prev));
    }, 5500);
  };

  const handleToggleLatencyWarning = () => {
    const activeProviderId = selectedProvider;
    const willWarn = !liveHealthByProvider[activeProviderId].degradedWarning;
    const stamp = new Date().toISOString().slice(11, 19) + ' UTC';
    setLiveHealthByProvider((prev) => ({
      ...prev,
      [activeProviderId]: {
        ...prev[activeProviderId],
        degradedWarning: willWarn,
        latencyMs: willWarn
          ? 152
          : SOVEREIGN_CLOUD_PROVIDERS[activeProviderId].baselineLatencyMs,
        uptimePct: willWarn
          ? Number((SOVEREIGN_CLOUD_PROVIDERS[activeProviderId].baselineUptimePct - 0.08).toFixed(2))
          : SOVEREIGN_CLOUD_PROVIDERS[activeProviderId].baselineUptimePct,
        lastHeartbeat: stamp,
      },
    }));
    showFeedback(
      willWarn
        ? `Simulated elevated API latency (152 ms) & uptime drop on ${providerMeta.shortName} — SLA ALERT triggered.`
        : `Cleared latency & uptime degradation on ${providerMeta.shortName} — SLA restored to Operational.`
    );
  };

  const handleSimulateSlaBreach = (targetId?: SovereignCloudProviderId) => {
    const partnerId =
      targetId ||
      (CORE_SLA_MONITORED_PARTNERS.includes(selectedProvider) ? selectedProvider : 'outscale');
    const meta = SOVEREIGN_CLOUD_PROVIDERS[partnerId];
    const stamp = new Date().toISOString().slice(11, 19) + ' UTC';

    setSelectedProvider(partnerId);
    setLiveHealthByProvider((prev) => ({
      ...prev,
      [partnerId]: {
        ...prev[partnerId],
        degradedWarning: true,
        slaUptimePenalty: 0.24,
        uptimePct: Number((meta.baselineUptimePct - 0.32).toFixed(2)),
        latencyMs: 164,
        lastHeartbeat: stamp,
      },
    }));

    // Also inject security group drift on the target partner so both uptime & security telemetry breach SLA
    const drift = meta.driftTarget;
    setSecurityGroupsByProvider((prev) => ({
      ...prev,
      [partnerId]: prev[partnerId].map((sg) =>
        sg.securityGroupId === drift.securityGroupId
          ? {
              ...sg,
              inboundSummary: drift.violationSummary,
              exposedPublicCidr: true,
              status: 'VIOLATION',
            }
          : sg
      ),
    }));
    setDeploymentsByProvider((prev) => ({
      ...prev,
      [partnerId]: prev[partnerId].map((d) =>
        d.id === drift.deploymentId
          ? {
              ...d,
              secNumCloudStatus: 'DRIFT_ALERT',
              lbuHealthState: 'DOWN',
              lbuStateReason: `SLA ALERT: ${drift.securityGroupId} policy drift & uptime drop`,
            }
          : d
      ),
    }));
    setIsSlaPanelOpen(true);
    showFeedback(
      `ALERT triggered on ${meta.shortName}: uptime & security telemetry drifted beyond SLA threshold.`
    );
  };

  const handleRemediatePartnerSla = (partnerId: SovereignCloudProviderId) => {
    const meta = SOVEREIGN_CLOUD_PROVIDERS[partnerId];
    const stamp = new Date().toISOString().slice(11, 19) + ' UTC';

    setSecurityGroupsByProvider((prev) => ({
      ...prev,
      [partnerId]: meta.securityGroups,
    }));
    setDeploymentsByProvider((prev) => ({
      ...prev,
      [partnerId]: meta.deployments,
    }));
    setLiveHealthByProvider((prev) => ({
      ...prev,
      [partnerId]: {
        ...prev[partnerId],
        degradedWarning: false,
        slaUptimePenalty: 0,
        uptimePct: meta.baselineUptimePct,
        latencyMs: meta.baselineLatencyMs,
        lastHeartbeat: stamp,
      },
    }));
    showFeedback(
      `Remediated SLA alert on ${meta.shortName} via ${meta.driftTarget.remediationApiCall}. Telemetry back inside SLA.`
    );
  };

  const handleRemediateAllAlerts = () => {
    activeAlertPartners.forEach((p) => handleRemediatePartnerSla(p.id));
    showFeedback('Remediation executed across all breached sovereign partners. All SLA states restored.');
  };

  const handleAcknowledgeAlert = (alertId: string) => {
    setSlaNotifications((prev) =>
      prev.map((n) => (n.id === alertId ? { ...n, acknowledged: true } : n))
    );
  };

  const handleAcknowledgeAllAlerts = () => {
    setSlaNotifications((prev) => prev.map((n) => ({ ...n, acknowledged: true })));
  };

  const handleUpdateSlaThreshold = (
    partnerId: SovereignCloudProviderId,
    field: keyof PartnerSlaThresholds,
    value: number
  ) => {
    if (Number.isNaN(value)) return;
    setSlaThresholdsByProvider((prev) => ({
      ...prev,
      [partnerId]: {
        ...prev[partnerId],
        [field]: value,
      },
    }));
  };

  const handlePollProviderApi = () => {
    setIsPolling(true);
    const activeProviderId = selectedProvider;
    const activeProviderMeta = SOVEREIGN_CLOUD_PROVIDERS[activeProviderId];
    const targetRegion =
      selectedRegion === 'all' ? activeProviderMeta.regions[0].id : selectedRegion;
    const unitCount = visibleDeployments.length;
    const sgCount = visibleSecurityGroups.length;

    setTimeout(() => {
      const now = new Date();
      const stamp = `${now.toISOString().slice(0, 10)} ${now.toISOString().slice(11, 19)} UTC`;
      const latency = 20 + Math.floor(Math.random() * 21);

      const newLog: SovereignApiAuditLog = {
        requestId: `${activeProviderId}-sync-${Math.floor(100000 + Math.random() * 899999)}`,
        provider: activeProviderId,
        timestamp: stamp,
        region: targetRegion,
        callName:
          activeProviderId === 'outscale'
            ? 'ReadVms + ReadVmsHealth + ReadApiLogs'
            : activeProviderId === 'scaleway'
              ? 'ListServers + ListClusters + ListEvents'
              : activeProviderId === 'ionis'
                ? 'GET /v1/ranges/health + VerifySandboxIsolation'
                : activeProviderId === 'ionos'
                  ? 'GET /datacenters + /k8s + /firewallrules'
                  : 'AssuredWorkloads.ListViolations + GKE.Get',
        service: `${activeProviderMeta.shortName} Control Plane`,
        sourceIp: '194.26.29.11',
        authScheme: activeProviderMeta.authProtocol,
        statusCode: 200,
        latencyMs: latency,
        summary: `Synchronized ${unitCount} IaaS/PaaS units & ${sgCount} firewall policies in ${targetRegion}`,
      };

      setAuditLogsByProvider((prev) => ({
        ...prev,
        [activeProviderId]: [newLog, ...prev[activeProviderId].slice(0, 14)],
      }));
      setLastSyncedByProvider((prev) => ({
        ...prev,
        [activeProviderId]: now.toISOString().slice(11, 19) + ' UTC',
      }));
      runAllPartnerHealthProbe();
      setIsPolling(false);
      showFeedback(
        `Synced ${activeProviderMeta.shortName} telemetry (${targetRegion}) via ${activeProviderMeta.authProtocol} — HTTP 200 (${latency} ms).`
      );
    }, 400);
  };

  const handleSimulateDrift = () => {
    const activeProviderId = selectedProvider;
    const target = providerMeta.driftTarget;

    setSecurityGroupsByProvider((prev) => ({
      ...prev,
      [activeProviderId]: prev[activeProviderId].map((sg) =>
        sg.securityGroupId === target.securityGroupId
          ? {
              ...sg,
              inboundSummary: target.violationSummary,
              exposedPublicCidr: true,
              status: 'VIOLATION',
            }
          : sg
      ),
    }));

    setDeploymentsByProvider((prev) => ({
      ...prev,
      [activeProviderId]: prev[activeProviderId].map((d) =>
        d.id === target.deploymentId
          ? {
              ...d,
              secNumCloudStatus: 'DRIFT_ALERT',
              lbuHealthState: 'DOWN',
              lbuStateReason: `Auto-isolated after ${target.securityGroupId} public CIDR exposure`,
            }
          : d
      ),
    }));

    const now = new Date();
    const stamp = `${now.toISOString().slice(0, 10)} ${now.toISOString().slice(11, 19)} UTC`;
    setAuditLogsByProvider((prev) => ({
      ...prev,
      [activeProviderId]: [
        {
          requestId: `${activeProviderId}-drift-${Math.floor(1000 + Math.random() * 8999)}`,
          provider: activeProviderId,
          timestamp: stamp,
          region: target.region,
          callName: 'PolicyMutationDetected',
          service: `${providerMeta.shortName} Audit Stream`,
          sourceIp: '203.0.113.77',
          authScheme: providerMeta.authProtocol,
          statusCode: 200,
          latencyMs: 29,
          summary: `DRIFT DETECTED on ${target.securityGroupId}: ${target.violationSummary}`,
        },
        ...prev[activeProviderId].slice(0, 14),
      ],
    }));

    showFeedback(
      `Sovereign Drift Alert (${providerMeta.shortName}): ${target.violationSummary} on ${target.securityGroupId} (${target.region}).`
    );
  };

  const handleRemediateDrift = () => {
    const activeProviderId = selectedProvider;
    const target = providerMeta.driftTarget;

    setSecurityGroupsByProvider((prev) => ({
      ...prev,
      [activeProviderId]: SOVEREIGN_CLOUD_PROVIDERS[activeProviderId].securityGroups,
    }));
    setDeploymentsByProvider((prev) => ({
      ...prev,
      [activeProviderId]: SOVEREIGN_CLOUD_PROVIDERS[activeProviderId].deployments,
    }));
    setLiveHealthByProvider((prev) => ({
      ...prev,
      [activeProviderId]: {
        ...prev[activeProviderId],
        degradedWarning: false,
        slaUptimePenalty: 0,
        uptimePct: SOVEREIGN_CLOUD_PROVIDERS[activeProviderId].baselineUptimePct,
        latencyMs: SOVEREIGN_CLOUD_PROVIDERS[activeProviderId].baselineLatencyMs,
        lastHeartbeat: new Date().toISOString().slice(11, 19) + ' UTC',
      },
    }));

    const now = new Date();
    const stamp = `${now.toISOString().slice(0, 10)} ${now.toISOString().slice(11, 19)} UTC`;
    setAuditLogsByProvider((prev) => ({
      ...prev,
      [activeProviderId]: [
        {
          requestId: `${activeProviderId}-fix-${Math.floor(1000 + Math.random() * 8999)}`,
          provider: activeProviderId,
          timestamp: stamp,
          region: target.region,
          callName: target.remediationApiCall,
          service: `${providerMeta.shortName} SOAR Remediation`,
          sourceIp: '194.26.29.11',
          authScheme: providerMeta.authProtocol,
          statusCode: 200,
          latencyMs: 25,
          summary: `AegisCore SOAR revoked public drift on ${target.securityGroupId} & restored ${target.deploymentId} UP`,
        },
        ...prev[activeProviderId].slice(0, 14),
      ],
    }));

    showFeedback(
      `Remediated ${target.securityGroupId} on ${providerMeta.shortName} via ${target.remediationApiCall}. Compliance restored to 100%.`
    );
  };

  const activeOutscaleProbe = useMemo(
    () =>
      OUTSCALE_API_PROBE_CATALOGUE.find((p) => p.id === selectedProbeId) ||
      OUTSCALE_API_PROBE_CATALOGUE[0],
    [selectedProbeId]
  );

  const activeOutscaleRegionMeta = useMemo(() => {
    const outscaleRegions = SOVEREIGN_CLOUD_PROVIDERS.outscale.regions;
    if (selectedRegion === 'eu-west-2') {
      return outscaleRegions[1];
    }
    return outscaleRegions[0];
  }, [selectedRegion]);

  const liveOutscaleProbeResponse = useMemo(() => {
    const outscaleDeps = deploymentsByProvider.outscale.filter((d) =>
      selectedRegion === 'all' ? true : d.region === selectedRegion
    );
    const outscaleSgs = securityGroupsByProvider.outscale.filter((sg) =>
      selectedRegion === 'all' ? true : sg.region === selectedRegion
    );
    const outscaleLogs = auditLogsByProvider.outscale.filter((l) =>
      selectedRegion === 'all' ? true : l.region === selectedRegion
    );

    const requestId = `osc-${activeOutscaleRegionMeta.id}-${selectedProbeId.toLowerCase()}-8841`;

    switch (selectedProbeId) {
      case 'ReadVms':
        return {
          Vms: outscaleDeps
            .filter((d) => d.layer === 'IaaS VM')
            .map((vm) => ({
              VmId: vm.id,
              VmName: vm.name,
              VmType: vm.instanceOrProfile.split(' ')[0],
              State: vm.lbuHealthState === 'UP' ? 'running' : 'isolated-quarantine',
              NetId: vm.netId,
              Placement: {
                SubregionName: vm.subregion,
                Tenancy: 'dedicated',
              },
              SecurityGroups: outscaleSgs
                .filter((sg) => sg.netId === vm.netId)
                .map((sg) => ({
                  SecurityGroupId: sg.securityGroupId,
                  SecurityGroupName: sg.securityGroupName,
                })),
              AegisCoreTelemetry: {
                PqcTunnel: vm.pqcTunnelAttached,
                SecNumCloudStatus: vm.secNumCloudStatus,
                CpuUtilPct: vm.cpuUtilPct,
                MemoryUtilPct: vm.memoryUtilPct,
              },
            })),
          ResponseContext: { RequestId: requestId },
        };
      case 'ReadVmsHealth':
        return {
          BackendVmHealth: outscaleDeps
            .filter((d) => d.layer === 'IaaS VM')
            .map((vm) => ({
              VmId: vm.id,
              State: vm.lbuHealthState === 'UP' ? 'UP' : 'DOWN',
              StateReason: vm.lbuStateReason,
              SubregionName: vm.subregion,
            })),
          ResponseContext: { RequestId: requestId },
        };
      case 'ReadNets':
        return {
          Nets: [
            {
              NetId: 'vpc-cg-88104a',
              IpRange: '10.42.0.0/16',
              State: 'available',
              Tenancy: 'dedicated',
              DhcpOptionsSetId: 'dopt-cg-9041f2',
              Tags: [
                { Key: 'Compliance', Value: 'ANSSI-SecNumCloud-3.2' },
                { Key: 'Region', Value: 'cloudgouv-eu-west-1' },
              ],
            },
            {
              NetId: 'vpc-eu2-44019f',
              IpRange: '10.44.0.0/16',
              State: 'available',
              Tenancy: 'dedicated',
              DhcpOptionsSetId: 'dopt-eu2-3109c4',
              Tags: [
                { Key: 'Compliance', Value: 'ISO-27001-HDS' },
                { Key: 'Region', Value: 'eu-west-2' },
              ],
            },
          ],
          ResponseContext: { RequestId: requestId },
        };
      case 'ReadSecurityGroups':
        return {
          SecurityGroups: outscaleSgs.map((sg) => ({
            SecurityGroupId: sg.securityGroupId,
            SecurityGroupName: sg.securityGroupName,
            NetId: sg.netId,
            InboundRulesSummary: sg.inboundSummary,
            OutboundRulesSummary: sg.outboundSummary,
            ExposedPublicCidr: sg.exposedPublicCidr,
            SecNumCloudAuditState: sg.status,
            ControlRef: sg.secNumCloudRuleRef,
          })),
          ResponseContext: { RequestId: requestId },
        };
      case 'ReadApiLogs':
        return {
          Logs: outscaleLogs.slice(0, 5).map((log) => ({
            RequestId: log.requestId,
            QueryDate: log.timestamp,
            QueryCallName: log.callName,
            QueryApiName: log.service,
            QueryIpAddress: log.sourceIp,
            ResponseStatusCode: log.statusCode,
            LatencyMs: log.latencyMs,
            Summary: log.summary,
          })),
          ResponseContext: { RequestId: requestId },
        };
      case 'OksReadClusters':
        return {
          Clusters: outscaleDeps
            .filter((d) => d.layer === 'PaaS K8s Cluster')
            .map((c) => ({
              ClusterId: c.id,
              ClusterName: c.name,
              Region: c.region,
              Subregions: c.subregion,
              ControlPlaneIsolation: 'dedicated-single-tenant',
              EtcdEncryption: 'AES-256-GCM-Sovereign-KMS',
              HealthStatus: c.lbuHealthState === 'UP' ? 'READY' : 'DEGRADED',
              Profile: c.instanceOrProfile,
              SecNumCloudStatus: c.secNumCloudStatus,
            })),
          AuthVerified: 'AWS4-HMAC-SHA256 + X-OTP-Code (MFA)',
          ResponseContext: { RequestId: requestId },
        };
      case 'OosAuditBuckets':
        return {
          Endpoint: activeOutscaleRegionMeta.storageEndpoint || 'https://oos.cloudgouv-eu-west-1.outscale.com',
          Bucket: 'aegiscore-secnumcloud-forensic-vault',
          Region: activeOutscaleRegionMeta.id,
          ObjectLockEnabled: 'Enabled',
          Rule: {
            DefaultRetention: { Mode: 'COMPLIANCE', Years: 5 },
          },
          TransportSecurity: 'TLS 1.3 + ML-KEM-768 Hybrid Gateway',
          MultiSubregionReplication: ['cloudgouv-eu-west-1a', 'cloudgouv-eu-west-1b', 'cloudgouv-eu-west-1c'],
          ResponseContext: { RequestId: requestId },
        };
    }
  }, [
    selectedProbeId,
    selectedRegion,
    deploymentsByProvider.outscale,
    securityGroupsByProvider.outscale,
    auditLogsByProvider.outscale,
    activeOutscaleRegionMeta,
  ]);

  const handleExecuteOutscaleProbe = () => {
    setIsExecutingProbe(true);
    const probe = activeOutscaleProbe;
    const regionId = activeOutscaleRegionMeta.id;
    setTimeout(() => {
      const now = new Date();
      const stamp = `${now.toISOString().slice(0, 10)} ${now.toISOString().slice(11, 19)} UTC`;
      const latency = 19 + Math.floor(Math.random() * 24);
      setLastProbeLatencyMs(latency);

      const newLog: SovereignApiAuditLog = {
        requestId: `oapi-probe-${Math.floor(100000 + Math.random() * 899999)}`,
        provider: 'outscale',
        timestamp: stamp,
        region: regionId,
        callName: probe.actionLabel,
        service: probe.plane,
        sourceIp: '194.26.29.11',
        authScheme: probe.plane === 'PaaS (OKS v2)' ? 'AWS4-HMAC-SHA256 + X-OTP-Code' : 'AWS4-HMAC-SHA256',
        statusCode: 200,
        latencyMs: latency,
        summary: `Executed live ${probe.actionLabel} verification (${probe.secNumCloudRef})`,
      };

      setAuditLogsByProvider((prev) => ({
        ...prev,
        outscale: [newLog, ...prev.outscale.slice(0, 14)],
      }));
      setLastSyncedByProvider((prev) => ({
        ...prev,
        outscale: now.toISOString().slice(11, 19) + ' UTC',
      }));
      setIsExecutingProbe(false);
      showFeedback(
        `Executed ${probe.httpMethod} ${probe.endpointPath} on ${regionId} via AWS4-HMAC-SHA256 — HTTP 200 (${latency} ms).`
      );
    }, 320);
  };

  const handleCopyCli = () => {
    navigator.clipboard.writeText(activeOutscaleProbe.cliCommand);
    setCopiedCli(true);
    setTimeout(() => setCopiedCli(false), 2000);
  };

  const handleDownloadOutscaleBundle = () => {
    const payload = {
      bundle: 'AegisCore 3DS OUTSCALE SecNumCloud 3.2 IaaS/PaaS Telemetry Snapshot',
      generatedAtUtc: new Date().toISOString(),
      regionScope: selectedRegion === 'all' ? ['cloudgouv-eu-west-1', 'eu-west-2'] : [selectedRegion],
      authProtocol: SOVEREIGN_CLOUD_PROVIDERS.outscale.authProtocol,
      complianceScorePct: metrics.compliancePct,
      deployments: deploymentsByProvider.outscale,
      securityGroups: securityGroupsByProvider.outscale,
      recentApiAuditLogs: auditLogsByProvider.outscale,
      secNumCloudControls: SOVEREIGN_CLOUD_PROVIDERS.outscale.controls,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-Outscale-SecNumCloud-Telemetry-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showFeedback('Downloaded 3DS OUTSCALE SecNumCloud 3.2 IaaS/PaaS telemetry dossier (.json).');
  };

  const hasActiveViolation = metrics.sgViolations > 0 || metrics.driftUnits > 0;
  const activePartnerDegraded = liveHealthByProvider[selectedProvider].degradedWarning;

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5">
      {/* REAL-TIME SLA BREACH ALERT NOTIFICATION BANNER */}
      {activeAlertPartners.length > 0 && (
        <div
          role="alert"
          aria-live="assertive"
          className="bg-rose-950/55 border border-rose-600/80 rounded-xl p-4 space-y-3"
        >
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <BellRing className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
              <div className="space-y-0.5">
                <div className="text-xs font-mono font-bold text-rose-200 flex flex-wrap items-center gap-2">
                  <span>ALERT STATE ACTIVE</span>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">
                    {activeAlertPartners.length}{' '}
                    {activeAlertPartners.length === 1 ? 'Partner' : 'Partners'} Beyond SLA Threshold
                  </span>
                </div>
                <p className="text-xs text-rose-200/85">
                  Real-time telemetry monitor detected uptime, latency, or security compliance drift exceeding defined SLA thresholds.
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-xs">
              <button
                type="button"
                onClick={handleAcknowledgeAllAlerts}
                className="px-2.5 py-1.5 rounded-lg bg-slate-950/80 hover:bg-slate-900 border border-rose-700/70 text-rose-200 transition-colors whitespace-nowrap cursor-pointer"
              >
                Acknowledge ({unacknowledgedAlertCount})
              </button>
              <button
                type="button"
                onClick={handleRemediateAllAlerts}
                className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold transition-colors whitespace-nowrap cursor-pointer"
              >
                Remediate All Alerts
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2.5">
            {activeAlertPartners.map((partner) => (
              <div
                key={partner.id}
                className="bg-slate-950/85 border border-rose-700/70 rounded-lg p-3 flex flex-col justify-between gap-2"
              >
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2 text-xs font-mono">
                    <span className="font-bold text-rose-200">{partner.shortName}</span>
                    <span className="text-rose-400 font-bold">ALERT</span>
                  </div>
                  <ul className="space-y-0.5 text-[11px] font-mono text-rose-200/90 tabular-nums">
                    {partner.breachDetails.map((b) => (
                      <li key={b.metricLabel}>
                        {b.metricLabel}: <strong className="text-white">{b.observed}</strong> (SLA {b.threshold})
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="flex items-center justify-between gap-2 pt-1.5 border-t border-rose-900/60 font-mono text-[11px]">
                  <button
                    type="button"
                    onClick={() => handleSelectProvider(partner.id)}
                    className="text-cyan-300 hover:text-cyan-200 cursor-pointer"
                  >
                    Inspect Telemetry
                  </button>
                  <button
                    type="button"
                    onClick={() => handleRemediatePartnerSla(partner.id)}
                    className="text-emerald-400 hover:text-emerald-300 font-semibold cursor-pointer"
                  >
                    Auto-Remediate
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Real-Time Partner Health Indicator Lights Matrix */}
      <div className="space-y-3 border-b border-slate-800 pb-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
              <Activity className="w-4 h-4 text-cyan-400 shrink-0" />
              <span className="text-cyan-400 font-semibold">
                Cloud Sovereign Partner — Real-Time Health &amp; SLA Monitor
              </span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span
                className={`tabular-nums font-semibold ${
                  activeAlertPartners.length > 0 ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {activeAlertPartners.length > 0
                  ? `${activeAlertPartners.length} ALERT Active`
                  : `${operationalPartnerCount} / ${PROVIDER_ORDER.length} SLA Nominal`}
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Live uptime and security compliance telemetry across 3DS OUTSCALE, OVHcloud, Scaleway, IONOS Cloud, IONIS, Google Cloud / S3NS, Microsoft Azure / Bleu, and Oracle Cloud / OCI EU Sovereign with automatic SLA threshold ALERT notifications.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-[11px]">
            <button
              type="button"
              onClick={() => setActiveSubTab('compliance_ecosystem')}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
                activeSubTab === 'compliance_ecosystem'
                  ? 'bg-cyan-950 border-cyan-700 text-cyan-200 font-semibold'
                  : 'bg-slate-950 hover:bg-slate-800 border-cyan-800/70 text-cyan-300'
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
              <span>
                SecNumCloud · LPM · NIS2 ({SOVEREIGN_COMPLIANCE_INTEGRATIONS.length})
              </span>
            </button>

            <button
              type="button"
              onClick={() => setIsSlaPanelOpen((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
                activeAlertPartners.length > 0 || isSlaPanelOpen
                  ? 'bg-rose-950/60 border-rose-700 text-rose-200'
                  : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
              }`}
            >
              {activeAlertPartners.length > 0 ? (
                <BellRing className="w-3.5 h-3.5 text-rose-400" />
              ) : (
                <Bell className="w-3.5 h-3.5 text-cyan-400" />
              )}
              <span>
                SLA Alerts &amp; Rules ({unacknowledgedAlertCount > 0 ? `${unacknowledgedAlertCount} New` : slaNotifications.length})
              </span>
            </button>

            <button
              type="button"
              onClick={() => handleSimulateSlaBreach()}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-rose-800/80 text-rose-300 transition-colors whitespace-nowrap cursor-pointer"
            >
              <AlertTriangle className="w-3 h-3" />
              <span>Simulate SLA Breach</span>
            </button>

            <button
              type="button"
              onClick={() => setIsLiveHeartbeatActive((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
                isLiveHeartbeatActive
                  ? 'bg-emerald-950/50 border-emerald-800/80 text-emerald-300'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {isLiveHeartbeatActive ? (
                <Pause className="w-3 h-3" />
              ) : (
                <Play className="w-3 h-3" />
              )}
              <span>{isLiveHeartbeatActive ? 'Live Probes: 4s' : 'Probes Paused'}</span>
            </button>

            <button
              type="button"
              onClick={runAllPartnerHealthProbe}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 transition-colors whitespace-nowrap cursor-pointer"
            >
              <RefreshCw className="w-3 h-3 text-cyan-400" />
              <span>Probe All</span>
            </button>

            <button
              type="button"
              onClick={handleToggleLatencyWarning}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
                activePartnerDegraded
                  ? 'bg-amber-950/60 border-amber-700 text-amber-200'
                  : 'bg-slate-950 hover:bg-slate-800 border-slate-800 text-slate-400 hover:text-amber-300'
              }`}
            >
              <AlertTriangle className="w-3 h-3" />
              <span>{activePartnerDegraded ? 'Clear Latency' : 'Test Latency'}</span>
            </button>
          </div>
        </div>

        {/* Collapsible Real-Time SLA Threshold Configurator & Notification Feed */}
        {isSlaPanelOpen && (
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2 text-xs font-mono text-slate-200 font-semibold">
                <SlidersHorizontal className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>Sovereign SLA Alert Thresholds (Outscale · Scaleway · IONIS) &amp; Live Notification Stream</span>
              </div>
              <div className="flex items-center gap-2 font-mono text-[11px]">
                <button
                  type="button"
                  onClick={() => setSlaThresholdsByProvider(DEFAULT_SLA_THRESHOLDS)}
                  className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 cursor-pointer"
                >
                  Reset SLA Defaults
                </button>
                <button
                  type="button"
                  onClick={() => setIsSlaPanelOpen(false)}
                  aria-label="Close SLA alerts panel"
                  className="p-1 text-slate-400 hover:text-slate-200 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
              {/* Left: Editable SLA Thresholds for Outscale, Scaleway & IONIS */}
              <div className="xl:col-span-7 space-y-2.5">
                <div className="text-[11px] font-mono text-slate-400">
                  Adjusting any threshold below live telemetry immediately triggers an ALERT state notification.
                </div>
                <div className="overflow-x-auto border border-slate-800 rounded-lg">
                  <table className="w-full text-left border-collapse text-xs font-mono">
                    <thead>
                      <tr className="bg-slate-900 text-slate-400 border-b border-slate-800 text-[11px]">
                        <th className="py-2 px-3">Partner</th>
                        <th className="py-2 px-2">Min Uptime (%)</th>
                        <th className="py-2 px-2">Min Compliance (%)</th>
                        <th className="py-2 px-2">Max RTT (ms)</th>
                        <th className="py-2 px-2 text-right">Test</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80 tabular-nums">
                      {CORE_SLA_MONITORED_PARTNERS.map((partnerId) => {
                        const summary = partnerHealthSummaries.find((p) => p.id === partnerId);
                        const threshold = slaThresholdsByProvider[partnerId];
                        return (
                          <tr key={partnerId} className="hover:bg-slate-900/50">
                            <td className="py-2 px-3 font-semibold text-slate-200 whitespace-nowrap">
                              <div className="flex items-center gap-2">
                                <span>{SOVEREIGN_CLOUD_PROVIDERS[partnerId].shortName}</span>
                                <span
                                  className={`text-[10px] ${
                                    summary?.isAlertState ? 'text-rose-400 font-bold' : 'text-emerald-400'
                                  }`}
                                >
                                  {summary?.isAlertState ? 'ALERT' : 'OK'}
                                </span>
                              </div>
                            </td>
                            <td className="py-2 px-2">
                              <input
                                type="number"
                                step="0.01"
                                min="95"
                                max="100"
                                value={threshold.minUptimePct}
                                onChange={(e) =>
                                  handleUpdateSlaThreshold(
                                    partnerId,
                                    'minUptimePct',
                                    parseFloat(e.target.value)
                                  )
                                }
                                aria-label={`${SOVEREIGN_CLOUD_PROVIDERS[partnerId].shortName} minimum uptime SLA percent`}
                                className="w-20 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                              />
                            </td>
                            <td className="py-2 px-2">
                              <input
                                type="number"
                                step="1"
                                min="50"
                                max="100"
                                value={threshold.minCompliancePct}
                                onChange={(e) =>
                                  handleUpdateSlaThreshold(
                                    partnerId,
                                    'minCompliancePct',
                                    parseInt(e.target.value, 10)
                                  )
                                }
                                aria-label={`${SOVEREIGN_CLOUD_PROVIDERS[partnerId].shortName} minimum security compliance percent`}
                                className="w-16 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                              />
                            </td>
                            <td className="py-2 px-2">
                              <input
                                type="number"
                                step="5"
                                min="10"
                                max="500"
                                value={threshold.maxLatencyMs}
                                onChange={(e) =>
                                  handleUpdateSlaThreshold(
                                    partnerId,
                                    'maxLatencyMs',
                                    parseInt(e.target.value, 10)
                                  )
                                }
                                aria-label={`${SOVEREIGN_CLOUD_PROVIDERS[partnerId].shortName} maximum API latency ms`}
                                className="w-16 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                              />
                            </td>
                            <td className="py-2 px-2 text-right whitespace-nowrap">
                              {summary?.isAlertState ? (
                                <button
                                  type="button"
                                  onClick={() => handleRemediatePartnerSla(partnerId)}
                                  className="px-2 py-1 rounded bg-emerald-950 hover:bg-emerald-900 border border-emerald-700 text-emerald-300 text-[11px] cursor-pointer"
                                >
                                  Resolve
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => handleSimulateSlaBreach(partnerId)}
                                  className="px-2 py-1 rounded bg-rose-950/70 hover:bg-rose-900 border border-rose-800 text-rose-200 text-[11px] cursor-pointer"
                                >
                                  Trigger ALERT
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Right: Real-Time Notification Feed */}
              <div className="xl:col-span-5 space-y-2">
                <div className="flex items-center justify-between text-[11px] font-mono">
                  <span className="text-slate-400">Real-Time SLA Notification Log</span>
                  {slaNotifications.length > 0 && (
                    <button
                      type="button"
                      onClick={() => setSlaNotifications([])}
                      className="text-slate-400 hover:text-slate-200 cursor-pointer"
                    >
                      Clear Log
                    </button>
                  )}
                </div>

                {slaNotifications.length === 0 ? (
                  <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 text-xs font-mono text-slate-400">
                    All sovereign partners (Outscale, Scaleway, IONIS, IONOS, Google) are currently operating within SLA thresholds. Trigger a breach or tighten a threshold to verify real-time ALERT dispatch.
                  </div>
                ) : (
                  <div className="space-y-1.5 max-h-[210px] overflow-y-auto pr-1">
                    {slaNotifications.map((notif) => (
                      <div
                        key={notif.id}
                        className={`rounded-lg p-2.5 border text-[11px] font-mono space-y-1 ${
                          notif.state === 'ALERT' && !notif.acknowledged
                            ? 'bg-rose-950/45 border-rose-700/80 text-rose-100'
                            : notif.state === 'RESOLVED'
                              ? 'bg-emerald-950/30 border-emerald-800/70 text-emerald-200'
                              : 'bg-slate-900 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-bold">
                            [{notif.state}] {notif.providerName} — {notif.metricLabel}
                          </span>
                          <span className="text-[10px] text-slate-400 tabular-nums shrink-0">
                            {notif.timestamp}
                          </span>
                        </div>
                        <div className="flex items-center justify-between gap-2 text-[10px] tabular-nums">
                          <span>
                            Observed: <strong>{notif.observedValue}</strong> · SLA: {notif.thresholdValue}
                          </span>
                          {notif.state === 'ALERT' && !notif.acknowledged && (
                            <button
                              type="button"
                              onClick={() => handleAcknowledgeAlert(notif.id)}
                              className="text-cyan-300 hover:text-cyan-200 underline cursor-pointer shrink-0"
                            >
                              Ack
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* 5-Partner Real-Time Health Indicator Cards */}
        <div
          role="tablist"
          aria-label="Sovereign partner real-time health status selector"
          className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-3"
        >
          {partnerHealthSummaries.map((partner) => {
            const isSelected = partner.id === selectedProvider;
            const lampColorClass =
              partner.status === 'alert'
                ? 'bg-rose-500 shadow-[0_0_10px_rgba(244,63,94,0.95)]'
                : partner.status === 'warning'
                  ? 'bg-amber-400 shadow-[0_0_10px_rgba(251,191,36,0.9)]'
                  : 'bg-emerald-400 shadow-[0_0_10px_rgba(52,211,153,0.85)]';
            const statusTextClass =
              partner.status === 'alert'
                ? 'text-rose-400 font-bold'
                : partner.status === 'warning'
                  ? 'text-amber-300'
                  : 'text-emerald-400';
            const barColorClass =
              partner.status === 'alert'
                ? 'bg-rose-500'
                : partner.status === 'warning'
                  ? 'bg-amber-400'
                  : 'bg-emerald-400';

            return (
              <button
                key={partner.id}
                type="button"
                role="tab"
                aria-selected={isSelected}
                onClick={() => handleSelectProvider(partner.id)}
                className={`text-left rounded-lg p-3.5 border transition-colors cursor-pointer space-y-2.5 ${
                  partner.isAlertState
                    ? isSelected
                      ? 'bg-rose-950/35 border-rose-500 ring-1 ring-rose-500/35'
                      : 'bg-rose-950/20 border-rose-700/80 hover:border-rose-500'
                    : isSelected
                      ? 'bg-slate-950 border-cyan-500/80 ring-1 ring-cyan-500/25'
                      : 'bg-slate-950/75 border-slate-800 hover:border-slate-700'
                }`}
              >
                {/* Top Row: Indicator Light + Partner Name */}
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      aria-label={`${partner.shortName} health status: ${partner.statusLabel}`}
                      className={`w-2.5 h-2.5 rounded-full shrink-0 ${lampColorClass}`}
                    />
                    <span className="text-xs font-bold text-slate-100 truncate">
                      {partner.shortName}
                    </span>
                  </div>
                  <span
                    className={`text-[10px] font-mono font-semibold whitespace-nowrap ${statusTextClass}`}
                  >
                    {partner.statusLabel}
                  </span>
                </div>

                {/* Uptime & Compliance Health Metrics */}
                <div className="grid grid-cols-2 gap-2 font-mono text-[11px] tabular-nums">
                  <div>
                    <div className="text-[10px] text-slate-500 font-sans">
                      Uptime (SLA {partner.sla.minUptimePct}%)
                    </div>
                    <div
                      className={`font-semibold ${
                        partner.uptimeBreached ? 'text-rose-400' : 'text-slate-100'
                      }`}
                    >
                      {partner.uptimePct.toFixed(2)}%
                    </div>
                  </div>
                  <div className="text-right">
                    <div className="text-[10px] text-slate-500 font-sans">Sec. Compliance</div>
                    <div className={`font-semibold ${statusTextClass}`}>
                      {partner.compliancePct}%
                    </div>
                  </div>
                </div>

                {/* Compliance Health Meter Bar */}
                <div className="h-1 w-full bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className={`h-full transition-all duration-300 ${barColorClass}`}
                    style={{ width: `${partner.compliancePct}%` }}
                  />
                </div>

                {/* Bottom Heartbeat & RTT Row */}
                <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 tabular-nums pt-0.5">
                  <span className={partner.latencyBreached ? 'text-rose-400 font-semibold' : ''}>
                    {partner.healthyUnits}/{partner.totalUnits} UP · {partner.latencyMs} ms
                  </span>
                  <span>{partner.lastHeartbeat.replace(' UTC', '')}</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* 48-Hour Predictive SLA Breach Telemetry Forecast (Outscale · Scaleway · IONIS) */}
      <PredictiveSlaBreachChart
        partners={partnerHealthSummaries
          .filter(
            (p): p is typeof p & { id: 'outscale' | 'scaleway' | 'ionis' } =>
              p.id === 'outscale' || p.id === 'scaleway' || p.id === 'ionis'
          )
          .map((p) => ({
            id: p.id,
            name: p.shortName,
            currentUptimePct: p.uptimePct,
            currentLatencyMs: p.latencyMs,
            minUptimeSlaPct: p.sla.minUptimePct,
            degradedWarning: liveHealthByProvider[p.id].degradedWarning,
          }))}
        onDispatchSocAlert={(payload) => {
          const nowStamp = new Date().toISOString().slice(11, 19) + ' UTC';
          const alertEntry: SlaAlertNotification = {
            id: `pred-sla-${payload.providerId}-${Date.now()}`,
            providerId: payload.providerId,
            providerName: payload.providerName,
            state: 'ALERT',
            metricLabel: `Predictive 48h SLA Breach (${payload.confidencePct}% Conf.)`,
            observedValue: `${payload.projectedMinUptimePct.toFixed(2)}% projected @ ${payload.windowLabel}`,
            thresholdValue: `>= ${payload.slaFloorPct.toFixed(2)}%`,
            timestamp: nowStamp,
            acknowledged: false,
          };
          setSlaNotifications((prev) => [alertEntry, ...prev].slice(0, 24));
          setIsSlaPanelOpen(true);
          showFeedback(
            `SOC Alert dispatched for ${payload.providerName}: ${payload.confidencePct}% breach confidence (${payload.projectedMinUptimePct.toFixed(2)}% projected @ ${payload.windowLabel}).`
          );
        }}
      />

      {/* Active Provider Header & Actions */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-emerald-400 font-semibold">{providerMeta.complianceTag}</span>
            <span aria-hidden="true">·</span>
            <span>{providerMeta.authProtocol}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Last Sync {lastSyncedAt}</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <Cloud className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>{providerMeta.fullName} — IaaS &amp; PaaS Telemetry</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">{providerMeta.description}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            <button
              type="button"
              onClick={() => setSelectedRegion('all')}
              className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                selectedRegion === 'all'
                  ? 'bg-cyan-950 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              All Regions
            </button>
            {providerMeta.regions.map((region) => (
              <button
                key={region.id}
                type="button"
                onClick={() => setSelectedRegion(region.id)}
                className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  selectedRegion === region.id
                    ? 'bg-cyan-950 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {region.id}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handlePollProviderApi}
            disabled={isPolling}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold transition-colors disabled:opacity-60 whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isPolling ? 'animate-spin' : ''}`} />
            <span>{isPolling ? 'Polling API...' : `Poll ${providerMeta.shortName} API`}</span>
          </button>

          {!hasActiveViolation ? (
            <button
              type="button"
              onClick={handleSimulateDrift}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-amber-700/70 text-amber-300 text-xs font-mono transition-colors whitespace-nowrap cursor-pointer"
            >
              <FlaskConical className="w-3.5 h-3.5" />
              <span>Test Drift Alert</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={handleRemediateDrift}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-emerald-950 hover:bg-emerald-900 border border-emerald-700 text-emerald-300 text-xs font-mono font-semibold transition-colors whitespace-nowrap cursor-pointer"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Enforce Sovereign Baseline</span>
            </button>
          )}
        </div>
      </div>

      {/* Active Compliance Drift Alert Banner */}
      {hasActiveViolation && (
        <div
          role="alert"
          className="bg-rose-950/45 border border-rose-700/80 rounded-lg p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <div className="flex items-start gap-2.5 text-xs">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold text-rose-200">
                Sovereign Compliance Drift Detected on {providerMeta.shortName} ({providerMeta.driftTarget.region})
              </div>
              <p className="text-rose-200/80 mt-0.5">
                Firewall policy <span className="font-mono font-semibold">{providerMeta.driftTarget.securityGroupId}</span> triggered <span className="font-mono">{providerMeta.driftTarget.violationSummary}</span>. AegisCore isolated workload <span className="font-mono">{providerMeta.driftTarget.deploymentId}</span> pending automated revocation.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleRemediateDrift}
            className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Revoke Rule via API
          </button>
        </div>
      )}

      {actionFeedback && (
        <div className="bg-slate-950 border border-cyan-800/80 rounded-lg px-3.5 py-2 text-xs font-mono text-cyan-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>{actionFeedback}</span>
        </div>
      )}

      {/* 4-Column Sovereign IaaS / PaaS KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-400 font-sans">Sovereign Compliance Posture</div>
          <div
            className={`text-xl font-bold mt-1 tabular-nums ${
              metrics.compliancePct === 100 ? 'text-emerald-400' : 'text-rose-400'
            }`}
          >
            {metrics.compliancePct}%
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-0.5">
            {hasActiveViolation ? '1 policy drift requires revocation' : 'Zero unauthorized public drift'}
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-400 font-sans">Healthy IaaS &amp; PaaS Units</div>
          <div className="text-xl font-bold text-slate-100 mt-1 tabular-nums">
            {metrics.healthyCount} / {metrics.totalUnits} UP
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-0.5 tabular-nums">
            {metrics.iaasOrMetalCount} IaaS/Metal · {metrics.paasCount} Managed K8s
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-400 font-sans">Firewall / Perimeter Audits</div>
          <div
            className={`text-xl font-bold mt-1 tabular-nums ${
              metrics.sgViolations === 0 ? 'text-cyan-300' : 'text-amber-400'
            }`}
          >
            {visibleSecurityGroups.length - metrics.sgViolations} / {visibleSecurityGroups.length} Clean
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-0.5">
            Continuous CIDR &amp; perimeter check
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-400 font-sans">Cloud Audit Stream</div>
          <div
            className="text-lg font-bold text-slate-100 mt-1 tabular-nums truncate"
            title={providerMeta.auditRetentionLabel}
          >
            {providerMeta.auditRetentionLabel}
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-0.5 truncate" title={providerMeta.authProtocol}>
            {providerMeta.authProtocol}
          </div>
        </div>
      </div>

      {/* Sub-Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-2.5">
        <div className="flex flex-wrap items-center gap-1.5 text-xs font-mono">
          {(
            [
              { id: 'fleet' as const, label: `IaaS & PaaS Fleet (${visibleDeployments.length})` },
              { id: 'security_groups' as const, label: `Firewalls & ACLs (${visibleSecurityGroups.length})` },
              { id: 'audit_logs' as const, label: `Cloud Audit Logs (${visibleLogs.length})` },
              ...(selectedProvider === 'outscale'
                ? [
                    {
                      id: 'outscale_api_explorer' as const,
                      label: 'OAPI / OKS / OOS Inspector',
                    },
                  ]
                : []),
              { id: 'compliance_api' as const, label: 'Sovereign Controls & CLI' },
              {
                id: 'compliance_ecosystem' as const,
                label: `SecNumCloud · LPM · NIS2 Ecosystem (${SOVEREIGN_COMPLIANCE_INTEGRATIONS.length})`,
              },
            ]
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveSubTab(tab.id)}
              className={`px-3 py-1.5 rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                activeSubTab === tab.id
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-800 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-3 text-xs">
          {onOpenComplianceArtifacts && (
            <button
              type="button"
              onClick={onOpenComplianceArtifacts}
              className="text-cyan-400 hover:text-cyan-300 font-mono inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
            >
              <Archive className="w-3.5 h-3.5" />
              <span>Export SecNumCloud Archive</span>
            </button>
          )}
          <a
            href={providerMeta.docsUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="text-slate-400 hover:text-slate-200 font-mono inline-flex items-center gap-1 whitespace-nowrap"
          >
            <span>{providerMeta.docsLabel}</span>
            <ExternalLink className="w-3 h-3" />
          </a>
        </div>
      </div>

      {/* TAB 1: IaaS VMs, Bare Metal & Managed K8s PaaS */}
      {activeSubTab === 'fleet' && (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-500">
                <th className="py-2 pr-3 font-semibold">Resource &amp; Layer</th>
                <th className="py-2 px-2 font-semibold">Region &amp; Network</th>
                <th className="py-2 px-2 font-semibold">Tenancy / PQC Tunnel</th>
                <th className="py-2 px-2 font-semibold">Health &amp; Telemetry</th>
                <th className="py-2 px-2 font-semibold text-right">CPU / Mem</th>
                <th className="py-2 pl-2 font-semibold text-right">Compliance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs">
              {visibleDeployments.map((unit) => (
                <tr
                  key={unit.id}
                  className={
                    unit.secNumCloudStatus === 'DRIFT_ALERT'
                      ? 'bg-rose-950/20'
                      : 'hover:bg-slate-950/50'
                  }
                >
                  <td className="py-3 pr-3">
                    <div className="font-semibold text-slate-100 flex items-center gap-1.5">
                      <Server className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                      <span>{unit.name}</span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                      {unit.id} · {unit.layer} · {unit.instanceOrProfile}
                    </div>
                  </td>
                  <td className="py-3 px-2 font-mono text-[11px] whitespace-nowrap">
                    <div className="text-slate-200">{unit.region}</div>
                    <div className="text-slate-500">{unit.netId}</div>
                  </td>
                  <td className="py-3 px-2 text-xs">
                    <div className="text-slate-200">{unit.tenancy}</div>
                    <div className="text-[11px] font-mono text-cyan-400/90 mt-0.5">
                      {unit.pqcTunnelAttached}
                    </div>
                  </td>
                  <td className="py-3 px-2">
                    <div
                      className={`text-xs font-mono font-semibold inline-flex items-center gap-1 ${
                        unit.lbuHealthState === 'UP' ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {unit.lbuHealthState === 'UP' ? (
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                      ) : (
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      )}
                      <span>{unit.lbuHealthState}</span>
                    </div>
                    <div
                      className="text-[11px] text-slate-400 mt-0.5 max-w-[240px] truncate"
                      title={unit.lbuStateReason}
                    >
                      {unit.lbuStateReason}
                    </div>
                  </td>
                  <td className="py-3 px-2 font-mono text-[11px] text-right tabular-nums whitespace-nowrap text-slate-300">
                    <div>{unit.cpuUtilPct}% CPU</div>
                    <div className="text-slate-500">{unit.memoryUtilPct}% RAM</div>
                  </td>
                  <td className="py-3 pl-2 text-right whitespace-nowrap font-mono text-[11px]">
                    {unit.secNumCloudStatus === 'COMPLIANT' ? (
                      <span className="text-emerald-400 font-semibold">Compliant</span>
                    ) : (
                      <button
                        type="button"
                        onClick={handleRemediateDrift}
                        className="px-2 py-1 rounded bg-emerald-950 hover:bg-emerald-900 border border-emerald-700 text-emerald-300 font-semibold transition-colors cursor-pointer"
                      >
                        Remediate Drift
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 2: Security Groups & Firewall Policies */}
      {activeSubTab === 'security_groups' && (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-500">
                <th className="py-2 pr-3 font-semibold">Policy / Security Group</th>
                <th className="py-2 px-2 font-semibold">Region / Net</th>
                <th className="py-2 px-2 font-semibold">Inbound &amp; Egress Rules</th>
                <th className="py-2 px-2 font-semibold">Control Mapping</th>
                <th className="py-2 pl-2 font-semibold text-right">Audit State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs">
              {visibleSecurityGroups.map((sg) => (
                <tr
                  key={sg.securityGroupId}
                  className={sg.status === 'VIOLATION' ? 'bg-rose-950/25' : 'hover:bg-slate-950/50'}
                >
                  <td className="py-3 pr-3 font-mono">
                    <div className="text-slate-100 font-semibold">{sg.securityGroupName}</div>
                    <div className="text-[11px] text-cyan-400">{sg.securityGroupId}</div>
                  </td>
                  <td className="py-3 px-2 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                    <div>{sg.region}</div>
                    <div className="text-slate-500">{sg.netId}</div>
                  </td>
                  <td className="py-3 px-2 font-mono text-[11px]">
                    <div className={sg.exposedPublicCidr ? 'text-rose-300 font-semibold' : 'text-slate-200'}>
                      {sg.inboundSummary}
                    </div>
                    <div className="text-slate-500 mt-0.5">Egress: {sg.outboundSummary}</div>
                  </td>
                  <td className="py-3 px-2 text-xs text-slate-400">{sg.secNumCloudRuleRef}</td>
                  <td className="py-3 pl-2 text-right font-mono text-[11px] whitespace-nowrap">
                    {sg.status === 'COMPLIANT' ? (
                      <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                        <Lock className="w-3.5 h-3.5 shrink-0" />
                        <span>Verified</span>
                      </span>
                    ) : (
                      <button
                        type="button"
                        onClick={handleRemediateDrift}
                        className="px-2.5 py-1 rounded bg-rose-950 hover:bg-rose-900 border border-rose-700 text-rose-200 font-semibold transition-colors cursor-pointer"
                      >
                        Revoke Drift
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 3: Cloud Audit Logs */}
      {activeSubTab === 'audit_logs' && (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-500">
                <th className="py-2 pr-3 font-semibold">Timestamp &amp; Request ID</th>
                <th className="py-2 px-2 font-semibold">API Method</th>
                <th className="py-2 px-2 font-semibold">Region &amp; Auth</th>
                <th className="py-2 px-2 font-semibold">Outcome Summary</th>
                <th className="py-2 pl-2 font-semibold text-right">HTTP / Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs font-mono">
              {visibleLogs.map((log) => (
                <tr key={log.requestId} className="hover:bg-slate-950/50">
                  <td className="py-2.5 pr-3 whitespace-nowrap">
                    <div className="text-slate-200 tabular-nums">{log.timestamp}</div>
                    <div className="text-[10px] text-slate-500">{log.requestId}</div>
                  </td>
                  <td className="py-2.5 px-2 whitespace-nowrap">
                    <div className="text-cyan-300 font-semibold">{log.callName}</div>
                    <div className="text-[10px] text-slate-500">{log.service}</div>
                  </td>
                  <td className="py-2.5 px-2 whitespace-nowrap">
                    <div className="text-slate-300">{log.region}</div>
                    <div className="text-[10px] text-slate-500">
                      {log.sourceIp} · {log.authScheme}
                    </div>
                  </td>
                  <td className="py-2.5 px-2 font-sans text-xs text-slate-300">{log.summary}</td>
                  <td className="py-2.5 pl-2 text-right tabular-nums whitespace-nowrap">
                    <span className="text-emerald-400 font-semibold">{log.statusCode}</span>
                    <span className="text-slate-500 ml-2">{log.latencyMs} ms</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 3.5: INTERACTIVE OUTSCALE OAPI / OKS / OOS LIVE TELEMETRY INSPECTOR */}
      {activeSubTab === 'outscale_api_explorer' && selectedProvider === 'outscale' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Left: Verified Outscale API Endpoint Selector */}
          <div className="lg:col-span-5 space-y-2.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                <Code2 className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>Verified OUTSCALE API Operations</span>
              </span>
              <span className="font-mono text-[11px] text-emerald-400">
                {activeOutscaleRegionMeta.id}
              </span>
            </div>

            <div className="space-y-2">
              {OUTSCALE_API_PROBE_CATALOGUE.map((probe) => {
                const isSelected = probe.id === selectedProbeId;
                return (
                  <button
                    key={probe.id}
                    type="button"
                    onClick={() => setSelectedProbeId(probe.id)}
                    className={`w-full text-left p-3 rounded-lg border transition-colors cursor-pointer space-y-1 ${
                      isSelected
                        ? 'bg-slate-950 border-cyan-500/80'
                        : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 font-mono text-xs">
                      <span className="font-bold text-slate-100">{probe.actionLabel}</span>
                      <span className="text-[10px] text-cyan-400 whitespace-nowrap">
                        {probe.plane}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-emerald-400/90">
                      {probe.secNumCloudRef}
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">{probe.purpose}</p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Right: Signed Request & Live State-Backed JSON Response */}
          <div className="lg:col-span-7 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
              <div className="space-y-0.5 min-w-0">
                <div className="text-xs font-mono font-bold text-cyan-300 break-all">
                  {activeOutscaleProbe.httpMethod}{' '}
                  {activeOutscaleProbe.plane === 'PaaS (OKS v2)'
                    ? `${activeOutscaleRegionMeta.paasEndpoint.replace('/api/v2', '')}${activeOutscaleProbe.endpointPath}`
                    : activeOutscaleProbe.plane === 'Storage (OOS S3)'
                      ? `${activeOutscaleRegionMeta.storageEndpoint || 'https://oos.cloudgouv-eu-west-1.outscale.com'}${activeOutscaleProbe.endpointPath}`
                      : `${activeOutscaleRegionMeta.iaasEndpoint.replace('/api/v1', '')}${activeOutscaleProbe.endpointPath}`}
                </div>
                <div className="text-[11px] font-mono text-slate-400">
                  Auth: AWS4-HMAC-SHA256 (partition: osc) · Header: X-OTP-Code MFA Verified
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={handleExecuteOutscaleProbe}
                  disabled={isExecutingProbe}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold transition-colors disabled:opacity-60 whitespace-nowrap cursor-pointer"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${isExecutingProbe ? 'animate-spin' : ''}`} />
                  <span>{isExecutingProbe ? 'Executing...' : 'Execute Signed Probe'}</span>
                </button>
                <button
                  type="button"
                  onClick={handleDownloadOutscaleBundle}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono transition-colors whitespace-nowrap cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Export Dossier (.json)</span>
                </button>
              </div>
            </div>

            {/* Request Payload & CLI Command */}
            <div className="space-y-2">
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className="text-slate-400">Signed Request Body &amp; osc-cli Equivalent</span>
                <button
                  type="button"
                  onClick={handleCopyCli}
                  className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 cursor-pointer"
                >
                  {copiedCli ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      <span className="text-emerald-400">Copied CLI</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy osc-cli</span>
                    </>
                  )}
                </button>
              </div>
              <pre className="bg-slate-900 border border-slate-800 rounded-lg p-3 text-[11px] font-mono text-slate-300 overflow-x-auto leading-relaxed">
                {activeOutscaleProbe.cliCommand}
              </pre>
            </div>

            {/* Live State-Backed Response Payload */}
            <div className="space-y-2">
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className="text-slate-400">
                  Live Telemetry Response ({activeOutscaleProbe.secNumCloudRef})
                </span>
                <span className="text-emerald-400 tabular-nums font-semibold">
                  HTTP 200 OK · {lastProbeLatencyMs} ms
                </span>
              </div>
              <pre className="bg-slate-900 border border-slate-800 rounded-lg p-3.5 text-[11px] font-mono text-cyan-200 overflow-x-auto max-h-[320px] overflow-y-auto leading-relaxed tabular-nums">
                {JSON.stringify(liveOutscaleProbeResponse, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: Sovereign Controls & CLI Reference */}
      {activeSubTab === 'compliance_api' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-7 space-y-2.5">
            {providerMeta.controls.map((ctrl) => (
              <div
                key={ctrl.controlId}
                className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-1.5"
              >
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="text-cyan-400 font-semibold">
                    {ctrl.controlId} · {ctrl.domain}
                  </span>
                  <span className="text-emerald-400 font-semibold">Verified</span>
                </div>
                <div className="text-xs font-mono text-slate-200">{ctrl.apiMechanism}</div>
                <p className="text-xs text-slate-400">{ctrl.evidenceNote}</p>
              </div>
            ))}
          </div>

          <div className="lg:col-span-5 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3 font-mono text-[11px]">
            <div className="flex items-center gap-2 text-slate-200 font-semibold text-xs">
              <Terminal className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>{providerMeta.cliTitle}</span>
            </div>
            <div className="space-y-2 text-slate-400">
              {providerMeta.regions.map((region) => (
                <div key={region.id} className="space-y-1">
                  <div className="text-slate-300 font-semibold">
                    {region.displayName} ({region.id})
                  </div>
                  <div className="text-cyan-300 break-all">IaaS: {region.iaasEndpoint}</div>
                  <div className="text-cyan-400/90 break-all">PaaS: {region.paasEndpoint}</div>
                  {region.storageEndpoint && (
                    <div className="text-emerald-400/90 break-all">
                      OOS S3: {region.storageEndpoint}
                    </div>
                  )}
                </div>
              ))}
            </div>
            <pre className="bg-slate-900 border border-slate-800 rounded-lg p-3 text-[10.5px] text-slate-300 overflow-x-auto leading-relaxed">
              {providerMeta.cliSnippet}
            </pre>
          </div>
        </div>
      )}

      {/* TAB 5: Researched SecNumCloud 3.2 · LPM (OIV) · NIS2 Sovereign Compliance Ecosystem */}
      {activeSubTab === 'compliance_ecosystem' && (
        <SovereignComplianceEcosystemMatrix onStatusFeedback={showFeedback} />
      )}

      {/* ZTNA & Zero Trust Best Practices for Cloud Security & Cloud Network Security */}
      <div className="pt-4 border-t border-slate-800 space-y-6">
        <CloudZeroTrustBestPracticesPanel />
        <OnPremCloudSecurityConsole />
      </div>
    </section>
  );
};
