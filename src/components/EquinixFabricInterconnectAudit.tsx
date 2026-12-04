import React, { useState, useMemo } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import {
  Network,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  RefreshCw,
  Search,
  Lock,
  Unlock,
  CheckCircle2,
  Activity,
  Cable,
  KeyRound,
  ArrowRightLeft,
  Radio,
  Server,
  BellRing,
  Zap,
} from 'lucide-react';

export const EU_INTER_DC_LATENCY_ALERT_THRESHOLD_MS = 15.0;

export type CrossConnectHealthStatus =
  | 'NOMINAL'
  | 'OPTICAL_DEGRADED'
  | 'LATENCY_THRESHOLD_ALERT'
  | 'PORT_SECURITY_ALERT'
  | 'PORT_LOCKED';

export interface EquinixCrossConnectRecord {
  id: string;
  circuitId: string;
  ibxSiteCode: 'PA4' | 'FR5' | 'AM5' | 'LD8' | 'MRS2' | 'D4-PAR';
  ibxSiteName: string;
  metroCity: string;
  cageId: string;
  patchPanelPort: string;
  aSideAppliance: string;
  zSideTarget: string;
  fabricServiceType: 'Equinix Fabric Port (100G)' | 'Dark Fiber Cross-Connect (400G)' | 'Cloud On-Ramp VC' | 'IXP Direct Cross-Connect';
  fiberMedia: string;
  lineRateGbps: number;
  utilizationPct: number;
  latencyMs: number;
  slaLatencyMs: number;
  jitterMs: number;
  txPowerDbm: number;
  rxPowerDbm: number;
  rxMinThresholdDbm: number;
  bitErrorRate: string;
  macsecStatus: 'AES-256-GCM-XPN Active' | 'Rekey Drift Warning' | 'Suspended (Port Locked)';
  transceiverSerialExpected: string;
  transceiverSerialObserved: string;
  cageTamperSeal: 'SEALED' | 'AUDIT_REQUIRED';
  dot1xBpduGuard: 'ENFORCED' | 'ALERT';
  healthStatus: CrossConnectHealthStatus;
  lastAuditedUtc: string;
  diverseBackupAvailable: boolean;
  activePathLabel: string;
}

export const INITIAL_EQUINIX_CROSS_CONNECTS: EquinixCrossConnectRecord[] = [
  {
    id: 'eqx-xc-pa4-01',
    circuitId: 'EQX-PA4-XC-10482',
    ibxSiteCode: 'PA4',
    ibxSiteName: 'Equinix PA4 (Pantin)',
    metroCity: 'Paris, FR',
    cageId: 'PAR-DC4-R01',
    patchPanelPort: 'PP-PA4-C04:01A / LC-APC',
    aSideAppliance: 'fw-stormshield-par01',
    zSideTarget: 'Outscale SecNumCloud Cloud On-Ramp (eu-west-2)',
    fabricServiceType: 'Cloud On-Ramp VC',
    fiberMedia: 'SMF OS2 · 100GBASE-LR4',
    lineRateGbps: 100,
    utilizationPct: 44,
    latencyMs: 0.82,
    slaLatencyMs: 2.0,
    jitterMs: 0.04,
    txPowerDbm: -1.4,
    rxPowerDbm: -3.2,
    rxMinThresholdDbm: -10.6,
    bitErrorRate: '1.1e-15',
    macsecStatus: 'AES-256-GCM-XPN Active',
    transceiverSerialExpected: 'QSFP28-PA4-88291A',
    transceiverSerialObserved: 'QSFP28-PA4-88291A',
    cageTamperSeal: 'SEALED',
    dot1xBpduGuard: 'ENFORCED',
    healthStatus: 'NOMINAL',
    lastAuditedUtc: '2026-12-01 22:00 UTC',
    diverseBackupAvailable: true,
    activePathLabel: 'Primary Duct A (North Pantin)',
  },
  {
    id: 'eqx-xc-pa4-02',
    circuitId: 'EQX-PA4-DF-20914',
    ibxSiteCode: 'PA4',
    ibxSiteName: 'Equinix PA4 (Pantin)',
    metroCity: 'Paris, FR',
    cageId: 'PAR-DC4-R01',
    patchPanelPort: 'PP-PA4-C04:08B / LC-APC',
    aSideAppliance: 'hsm-sovereign-par01',
    zSideTarget: 'DATA4 Paris-Saclay (Marcoussis Sovereign Vault)',
    fabricServiceType: 'Dark Fiber Cross-Connect (400G)',
    fiberMedia: 'SMF G.652.D · 400GBASE-ZR+',
    lineRateGbps: 400,
    utilizationPct: 28,
    latencyMs: 1.18,
    slaLatencyMs: 2.5,
    jitterMs: 0.03,
    txPowerDbm: 0.5,
    rxPowerDbm: -4.1,
    rxMinThresholdDbm: -12.0,
    bitErrorRate: '4.2e-16',
    macsecStatus: 'AES-256-GCM-XPN Active',
    transceiverSerialExpected: 'QSFPDD-D4-55019K',
    transceiverSerialObserved: 'QSFPDD-D4-55019K',
    cageTamperSeal: 'SEALED',
    dot1xBpduGuard: 'ENFORCED',
    healthStatus: 'NOMINAL',
    lastAuditedUtc: '2026-12-01 22:00 UTC',
    diverseBackupAvailable: true,
    activePathLabel: 'Metro Dark Fiber Ring East',
  },
  {
    id: 'eqx-xc-fr5-01',
    circuitId: 'EQX-FR5-XC-33107',
    ibxSiteCode: 'FR5',
    ibxSiteName: 'Equinix FR5 (Kleyerstraße)',
    metroCity: 'Frankfurt, DE',
    cageId: 'FRA-DC1-R02',
    patchPanelPort: 'PP-FR5-C11:14A / LC-UPC',
    aSideAppliance: 'fw-cisco-ftd-01',
    zSideTarget: 'DE-CIX Frankfurt Sovereign Peering Fabric',
    fabricServiceType: 'IXP Direct Cross-Connect',
    fiberMedia: 'SMF OS2 · 100GBASE-LR4',
    lineRateGbps: 100,
    utilizationPct: 61,
    latencyMs: 1.45,
    slaLatencyMs: 2.0,
    jitterMs: 0.09,
    txPowerDbm: -1.8,
    rxPowerDbm: -4.9,
    rxMinThresholdDbm: -10.6,
    bitErrorRate: '2.8e-14',
    macsecStatus: 'Rekey Drift Warning',
    transceiverSerialExpected: 'QSFP28-FR5-44102C',
    transceiverSerialObserved: 'QSFP28-UNREG-9910X',
    cageTamperSeal: 'AUDIT_REQUIRED',
    dot1xBpduGuard: 'ALERT',
    healthStatus: 'PORT_SECURITY_ALERT',
    lastAuditedUtc: '2026-12-01 22:00 UTC',
    diverseBackupAvailable: true,
    activePathLabel: 'Primary MMR Kleyerstraße 90',
  },
  {
    id: 'eqx-xc-fr5-02',
    circuitId: 'EQX-FR5-FAB-77821',
    ibxSiteCode: 'FR5',
    ibxSiteName: 'Equinix FR5 (Kleyerstraße)',
    metroCity: 'Frankfurt, DE',
    cageId: 'FRA-DC1-R02',
    patchPanelPort: 'PP-FR5-C11:19B / LC-APC',
    aSideAppliance: 'fw-paloalto-01',
    zSideTarget: 'Equinix Fabric Backbone VC -> Paris PA4',
    fabricServiceType: 'Equinix Fabric Port (100G)',
    fiberMedia: 'DWDM C-Band · 100GBASE-LR4',
    lineRateGbps: 100,
    utilizationPct: 53,
    latencyMs: 6.42,
    slaLatencyMs: 8.5,
    jitterMs: 0.14,
    txPowerDbm: -1.1,
    rxPowerDbm: -3.8,
    rxMinThresholdDbm: -10.6,
    bitErrorRate: '1.9e-15',
    macsecStatus: 'AES-256-GCM-XPN Active',
    transceiverSerialExpected: 'QSFP28-FR5-77410M',
    transceiverSerialObserved: 'QSFP28-FR5-77410M',
    cageTamperSeal: 'SEALED',
    dot1xBpduGuard: 'ENFORCED',
    healthStatus: 'NOMINAL',
    lastAuditedUtc: '2026-12-01 22:00 UTC',
    diverseBackupAvailable: true,
    activePathLabel: 'FLAP-D Rhine-Main Primary',
  },
  {
    id: 'eqx-xc-am5-01',
    circuitId: 'EQX-AM5-XC-51904',
    ibxSiteCode: 'AM5',
    ibxSiteName: 'Equinix AM5 (Science Park)',
    metroCity: 'Amsterdam, NL',
    cageId: 'AMS-DC5-R03',
    patchPanelPort: 'PP-AM5-C02:05A / LC-APC',
    aSideAppliance: 'fw-fortigate-01',
    zSideTarget: 'AMS-IX Core Exchange & North Sea Fiber Ring',
    fabricServiceType: 'IXP Direct Cross-Connect',
    fiberMedia: 'SMF OS2 · 100GBASE-LR4',
    lineRateGbps: 100,
    utilizationPct: 49,
    latencyMs: 0.94,
    slaLatencyMs: 2.0,
    jitterMs: 0.05,
    txPowerDbm: -1.2,
    rxPowerDbm: -3.5,
    rxMinThresholdDbm: -10.6,
    bitErrorRate: '8.7e-16',
    macsecStatus: 'AES-256-GCM-XPN Active',
    transceiverSerialExpected: 'QSFP28-AM5-30218R',
    transceiverSerialObserved: 'QSFP28-AM5-30218R',
    cageTamperSeal: 'SEALED',
    dot1xBpduGuard: 'ENFORCED',
    healthStatus: 'NOMINAL',
    lastAuditedUtc: '2026-12-01 22:00 UTC',
    diverseBackupAvailable: true,
    activePathLabel: 'Science Park Primary Conduit',
  },
  {
    id: 'eqx-xc-ld8-01',
    circuitId: 'EQX-LD8-FAB-64219',
    ibxSiteCode: 'LD8',
    ibxSiteName: 'Equinix LD8 (Harbour Exchange)',
    metroCity: 'London, UK',
    cageId: 'LON-DC8-R01',
    patchPanelPort: 'PP-LD8-C07:22A / LC-APC',
    aSideAppliance: 'fw-openbsd-edge01',
    zSideTarget: 'LINX LON1 & Amitié Transatlantic Backhaul',
    fabricServiceType: 'Equinix Fabric Port (100G)',
    fiberMedia: 'SMF OS2 · 100GBASE-LR4',
    lineRateGbps: 100,
    utilizationPct: 58,
    latencyMs: 5.12,
    slaLatencyMs: 6.5,
    jitterMs: 0.11,
    txPowerDbm: -1.6,
    rxPowerDbm: -4.4,
    rxMinThresholdDbm: -10.6,
    bitErrorRate: '1.4e-15',
    macsecStatus: 'AES-256-GCM-XPN Active',
    transceiverSerialExpected: 'QSFP28-LD8-61922B',
    transceiverSerialObserved: 'QSFP28-LD8-61922B',
    cageTamperSeal: 'SEALED',
    dot1xBpduGuard: 'ENFORCED',
    healthStatus: 'NOMINAL',
    lastAuditedUtc: '2026-12-01 22:00 UTC',
    diverseBackupAvailable: true,
    activePathLabel: 'Channel Tunnel North Fiber',
  },
  {
    id: 'eqx-xc-mrs2-01',
    circuitId: 'EQX-MRS2-EXT-88403',
    ibxSiteCode: 'MRS2',
    ibxSiteName: 'Interxion MRS1/2 (Equinix Fabric Ext.)',
    metroCity: 'Marseille, FR',
    cageId: 'MRS-DC2-R04',
    patchPanelPort: 'PP-MRS2-C09:03B / LC-APC',
    aSideAppliance: 'bm-hypervisor-mrs04',
    zSideTarget: 'Equinix PA4 Paris <-> Interxion MRS2 (2Africa / Rhône Backbone)',
    fabricServiceType: 'Equinix Fabric Port (100G)',
    fiberMedia: 'SMF OS2 · 100GBASE-ER4',
    lineRateGbps: 100,
    utilizationPct: 78,
    latencyMs: 16.42,
    slaLatencyMs: 15.0,
    jitterMs: 1.14,
    txPowerDbm: -0.9,
    rxPowerDbm: -11.4,
    rxMinThresholdDbm: -10.6,
    bitErrorRate: '3.9e-11',
    macsecStatus: 'AES-256-GCM-XPN Active',
    transceiverSerialExpected: 'QSFP28-MRS-10447E',
    transceiverSerialObserved: 'QSFP28-MRS-10447E',
    cageTamperSeal: 'SEALED',
    dot1xBpduGuard: 'ENFORCED',
    healthStatus: 'LATENCY_THRESHOLD_ALERT',
    lastAuditedUtc: '2026-12-01 22:00 UTC',
    diverseBackupAvailable: true,
    activePathLabel: 'Rhône Valley Primary (Attenuated Splice · >15ms Breach)',
  },
];

interface EquinixFabricInterconnectAuditProps {
  crossConnects: EquinixCrossConnectRecord[];
  onUpdateCrossConnects: (
    next: EquinixCrossConnectRecord[],
    auditEvent?: {
      targetScope: string;
      rackLocation: string;
      resultSummary: string;
      eventType: 'SINGLE_SWEEP' | 'FULL_SWEEP' | 'QUARANTINED' | 'PATCHED';
    }
  ) => void;
}

export const EquinixFabricInterconnectAudit: React.FC<EquinixFabricInterconnectAuditProps> = ({
  crossConnects,
  onUpdateCrossConnects,
}) => {
  const [selectedId, setSelectedId] = useState<string>(() => {
    const alertLink = crossConnects.find(
      (c) =>
        c.healthStatus === 'LATENCY_THRESHOLD_ALERT' ||
        c.healthStatus === 'PORT_SECURITY_ALERT' ||
        c.healthStatus === 'OPTICAL_DEGRADED'
    );
    return alertLink?.id || crossConnects[0]?.id || '';
  });
  const [siteFilter, setSiteFilter] = useState<string>('ALL');
  const [healthFilter, setHealthFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [isAuditing, setIsAuditing] = useState<boolean>(false);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [latencyAlertThresholdMs, setLatencyAlertThresholdMs] = useState<number>(
    EU_INTER_DC_LATENCY_ALERT_THRESHOLD_MS
  );
  const [acknowledgedAlertIds, setAcknowledgedAlertIds] = useState<string[]>([]);

  const showNotice = (msg: string) => {
    setActionNotice(msg);
    window.setTimeout(() => setActionNotice(null), 4500);
  };

  const formatUtcNow = () => {
    const now = new Date();
    return `${now.toISOString().slice(0, 10)} ${now.toISOString().slice(11, 19)} UTC`;
  };

  const latencyBreachLinks = useMemo(
    () =>
      crossConnects.filter(
        (c) => c.healthStatus !== 'PORT_LOCKED' && c.latencyMs > latencyAlertThresholdMs
      ),
    [crossConnects, latencyAlertThresholdMs]
  );

  const activeUnackedLatencyAlerts = useMemo(
    () => latencyBreachLinks.filter((c) => !acknowledgedAlertIds.includes(c.id)),
    [latencyBreachLinks, acknowledgedAlertIds]
  );

  const metrics = useMemo(() => {
    const total = crossConnects.length;
    const nominal = crossConnects.filter(
      (c) => c.healthStatus === 'NOMINAL' && c.latencyMs <= latencyAlertThresholdMs
    ).length;
    const degraded = crossConnects.filter(
      (c) =>
        c.healthStatus === 'OPTICAL_DEGRADED' ||
        c.healthStatus === 'LATENCY_THRESHOLD_ALERT' ||
        c.latencyMs > latencyAlertThresholdMs
    ).length;
    const portAlerts = crossConnects.filter((c) => c.healthStatus === 'PORT_SECURITY_ALERT').length;
    const locked = crossConnects.filter((c) => c.healthStatus === 'PORT_LOCKED').length;
    const avgLatency =
      total > 0
        ? crossConnects.reduce((acc, c) => acc + c.latencyMs, 0) / total
        : 0;
    const macsecProtected = crossConnects.filter(
      (c) => c.macsecStatus === 'AES-256-GCM-XPN Active'
    ).length;
    const totalCapacityGbps = crossConnects.reduce((acc, c) => acc + c.lineRateGbps, 0);
    return {
      total,
      nominal,
      degraded,
      portAlerts,
      locked,
      avgLatency,
      macsecProtected,
      totalCapacityGbps,
      latencyBreachCount: latencyBreachLinks.length,
    };
  }, [crossConnects, latencyAlertThresholdMs, latencyBreachLinks.length]);

  const filteredLinks = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return crossConnects.filter((link) => {
      if (siteFilter !== 'ALL' && link.ibxSiteCode !== siteFilter) return false;
      if (healthFilter === 'LATENCY_THRESHOLD_ALERT') {
        if (link.latencyMs <= latencyAlertThresholdMs && link.healthStatus !== 'LATENCY_THRESHOLD_ALERT') {
          return false;
        }
      } else if (healthFilter !== 'ALL' && link.healthStatus !== healthFilter) {
        return false;
      }
      if (!q) return true;
      return (
        link.circuitId.toLowerCase().includes(q) ||
        link.ibxSiteName.toLowerCase().includes(q) ||
        link.aSideAppliance.toLowerCase().includes(q) ||
        link.zSideTarget.toLowerCase().includes(q) ||
        link.patchPanelPort.toLowerCase().includes(q) ||
        link.transceiverSerialObserved.toLowerCase().includes(q)
      );
    });
  }, [crossConnects, siteFilter, healthFilter, searchQuery, latencyAlertThresholdMs]);

  const selectedLink = useMemo(
    () => crossConnects.find((c) => c.id === selectedId) || filteredLinks[0] || crossConnects[0],
    [crossConnects, selectedId, filteredLinks]
  );

  const latencyChartData = useMemo(() => {
    return crossConnects.map((c) => {
      const overThreshold = c.latencyMs > latencyAlertThresholdMs;
      return {
        id: c.id,
        name: `${c.ibxSiteCode} · ${c.circuitId.slice(-5)}`,
        latencyMs: c.latencyMs,
        slaLatencyMs: c.slaLatencyMs,
        color:
          overThreshold || c.healthStatus === 'LATENCY_THRESHOLD_ALERT'
            ? '#f43f5e'
            : c.healthStatus === 'PORT_SECURITY_ALERT'
            ? '#fb7185'
            : c.healthStatus === 'OPTICAL_DEGRADED'
            ? '#f59e0b'
            : c.healthStatus === 'PORT_LOCKED'
            ? '#a855f7'
            : '#10b981',
      };
    });
  }, [crossConnects, latencyAlertThresholdMs]);

  const handleSimulateLatencySpike = () => {
    const nowUtc = formatUtcNow();
    const target =
      crossConnects.find((c) => c.id === 'eqx-xc-fr5-02' && c.latencyMs <= latencyAlertThresholdMs) ||
      crossConnects.find((c) => c.healthStatus === 'NOMINAL' && c.latencyMs <= latencyAlertThresholdMs) ||
      crossConnects[0];
    if (!target) return;

    const spikedLatency = Number((latencyAlertThresholdMs + 3.45 + Math.random() * 2.4).toFixed(2));
    const updated = crossConnects.map((item) =>
      item.id === target.id
        ? {
            ...item,
            latencyMs: spikedLatency,
            jitterMs: 1.48,
            healthStatus: 'LATENCY_THRESHOLD_ALERT' as CrossConnectHealthStatus,
            activePathLabel: 'Primary Inter-DC Path (Congestion / Optical Detour >15ms)',
            lastAuditedUtc: nowUtc,
          }
        : item
    );
    setAcknowledgedAlertIds((prev) => prev.filter((id) => id !== target.id));
    setSelectedId(target.id);
    onUpdateCrossConnects(updated, {
      eventType: 'SINGLE_SWEEP',
      targetScope: `${target.circuitId} (${target.ibxSiteCode} EU Inter-DC)`,
      rackLocation: `${target.cageId} · ${target.patchPanelPort}`,
      resultSummary: `LATENCY THRESHOLD ALERT: European cross-connect RTT spiked to ${spikedLatency} ms, breaching the ${latencyAlertThresholdMs.toFixed(1)} ms ceiling (+${(
        spikedLatency - latencyAlertThresholdMs
      ).toFixed(2)} ms). Diverse path failover recommended.`,
    });
    showNotice(
      `ALERT triggered: ${target.circuitId} reached ${spikedLatency} ms (> ${latencyAlertThresholdMs.toFixed(1)} ms EU ceiling).`
    );
  };

  const handleRunInterconnectSweep = () => {
    if (isAuditing) return;
    setIsAuditing(true);
    window.setTimeout(() => {
      const nowUtc = formatUtcNow();
      const updated = crossConnects.map((link) => {
        if (link.healthStatus === 'PORT_LOCKED') {
          return { ...link, lastAuditedUtc: nowUtc };
        }
        const delta = Number(((Math.random() - 0.5) * 0.08).toFixed(2));
        const nextLatency = Math.max(0.4, Number((link.latencyMs + delta).toFixed(2)));
        const nextHealth: CrossConnectHealthStatus =
          link.healthStatus === 'PORT_SECURITY_ALERT'
            ? 'PORT_SECURITY_ALERT'
            : nextLatency > latencyAlertThresholdMs
            ? 'LATENCY_THRESHOLD_ALERT'
            : link.rxPowerDbm < link.rxMinThresholdDbm
            ? 'OPTICAL_DEGRADED'
            : 'NOMINAL';
        return {
          ...link,
          latencyMs: nextLatency,
          healthStatus: nextHealth,
          lastAuditedUtc: nowUtc,
        };
      });

      const breachCount = updated.filter(
        (c) => c.healthStatus !== 'PORT_LOCKED' && c.latencyMs > latencyAlertThresholdMs
      ).length;
      const alertCount = updated.filter(
        (c) =>
          c.healthStatus === 'PORT_SECURITY_ALERT' ||
          c.healthStatus === 'OPTICAL_DEGRADED' ||
          c.healthStatus === 'LATENCY_THRESHOLD_ALERT'
      ).length;

      onUpdateCrossConnects(updated, {
        eventType: 'FULL_SWEEP',
        targetScope: `Equinix Fabric Interconnects (${updated.length} Cross-Connects)`,
        rackLocation: 'PA4 · FR5 · AM5 · LD8 · MRS2',
        resultSummary: `Optical DOM & physical port security sweep completed across ${updated.length} circuits: ${updated.filter((c) => c.healthStatus === 'NOMINAL').length} nominal, ${breachCount} exceeding ${latencyAlertThresholdMs}ms EU latency ceiling, ${alertCount} total alert(s).`,
      });
      setIsAuditing(false);
      showNotice(
        `Completed Equinix Fabric audit (${updated.length} circuits · ${breachCount} above ${latencyAlertThresholdMs}ms threshold).`
      );
    }, 650);
  };

  const handleRemediatePortSecurity = (link: EquinixCrossConnectRecord) => {
    const nowUtc = formatUtcNow();
    const updated = crossConnects.map((item) =>
      item.id === link.id
        ? {
            ...item,
            macsecStatus: 'AES-256-GCM-XPN Active' as const,
            transceiverSerialObserved: item.transceiverSerialExpected,
            cageTamperSeal: 'SEALED' as const,
            dot1xBpduGuard: 'ENFORCED' as const,
            healthStatus: 'NOMINAL' as CrossConnectHealthStatus,
            lastAuditedUtc: nowUtc,
          }
        : item
    );
    onUpdateCrossConnects(updated, {
      eventType: 'PATCHED',
      targetScope: `${link.circuitId} (${link.ibxSiteCode})`,
      rackLocation: `${link.cageId} · ${link.patchPanelPort}`,
      resultSummary: `Re-keyed IEEE 802.1AE MACsec SA (AES-256-GCM-XPN), verified Smart-Hands transceiver DOM serial ${link.transceiverSerialExpected}, and re-sealed patch-panel tamper sensor.`,
    });
    showNotice(`MACsec re-keyed & transceiver attested on ${link.circuitId}.`);
  };

  const handleFailoverDiversePath = (link: EquinixCrossConnectRecord) => {
    const nowUtc = formatUtcNow();
    const restoredLatency = Number(
      Math.min(latencyAlertThresholdMs * 0.52, Math.max(1.2, link.slaLatencyMs * 0.62)).toFixed(2)
    );
    const updated = crossConnects.map((item) =>
      item.id === link.id
        ? {
            ...item,
            latencyMs: restoredLatency,
            jitterMs: 0.08,
            rxPowerDbm: -3.6,
            bitErrorRate: '1.3e-15',
            activePathLabel: 'Diverse Backup Dark Fiber (Auto-Switched)',
            healthStatus: 'NOMINAL' as CrossConnectHealthStatus,
            lastAuditedUtc: nowUtc,
          }
        : item
    );
    setAcknowledgedAlertIds((prev) => prev.filter((id) => id !== link.id));
    onUpdateCrossConnects(updated, {
      eventType: 'PATCHED',
      targetScope: `${link.circuitId} (${link.ibxSiteCode})`,
      rackLocation: `${link.cageId} · ${link.patchPanelPort}`,
      resultSummary: `Failed over congested/attenuated fiber pair to diverse Equinix Fabric dark-fiber path; optical Rx restored to -3.6 dBm and RTT reduced to ${restoredLatency} ms (cleared >${latencyAlertThresholdMs}ms EU threshold alert).`,
    });
    showNotice(`Traffic rerouted to diverse dark-fiber path on ${link.circuitId} (${restoredLatency} ms).`);
  };

  const handleTogglePortLock = (link: EquinixCrossConnectRecord) => {
    const nowUtc = formatUtcNow();
    const locking = link.healthStatus !== 'PORT_LOCKED';
    const updated = crossConnects.map((item) => {
      if (item.id !== link.id) return item;
      if (locking) {
        return {
          ...item,
          healthStatus: 'PORT_LOCKED' as CrossConnectHealthStatus,
          macsecStatus: 'Suspended (Port Locked)' as const,
          lastAuditedUtc: nowUtc,
        };
      }
      const restored: CrossConnectHealthStatus =
        item.transceiverSerialObserved !== item.transceiverSerialExpected ||
        item.cageTamperSeal === 'AUDIT_REQUIRED'
          ? 'PORT_SECURITY_ALERT'
          : item.rxPowerDbm < item.rxMinThresholdDbm || item.latencyMs > item.slaLatencyMs
          ? 'OPTICAL_DEGRADED'
          : 'NOMINAL';
      return {
        ...item,
        healthStatus: restored,
        macsecStatus:
          restored === 'PORT_SECURITY_ALERT'
            ? ('Rekey Drift Warning' as const)
            : ('AES-256-GCM-XPN Active' as const),
        lastAuditedUtc: nowUtc,
      };
    });

    onUpdateCrossConnects(updated, {
      eventType: locking ? 'QUARANTINED' : 'SINGLE_SWEEP',
      targetScope: `${link.circuitId} (${link.ibxSiteCode})`,
      rackLocation: `${link.cageId} · ${link.patchPanelPort}`,
      resultSummary: locking
        ? `Administratively shut down physical Equinix Fabric port ${link.patchPanelPort} for Layer-1 security containment.`
        : `Re-enabled physical Equinix Fabric port ${link.patchPanelPort} and resumed optical/MACsec telemetry.`,
    });
    showNotice(
      locking
        ? `Physical port ${link.patchPanelPort} administratively locked.`
        : `Physical port ${link.patchPanelPort} unlocked and re-attested.`
    );
  };

  const renderHealthStatus = (status: CrossConnectHealthStatus) => {
    switch (status) {
      case 'NOMINAL':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400">
            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
            Nominal
          </span>
        );
      case 'LATENCY_THRESHOLD_ALERT':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-400">
            <BellRing className="w-3.5 h-3.5 shrink-0" />
            &gt;{latencyAlertThresholdMs}ms Breach
          </span>
        );
      case 'OPTICAL_DEGRADED':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            Optical Degraded
          </span>
        );
      case 'PORT_SECURITY_ALERT':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-400">
            <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
            Port Security Alert
          </span>
        );
      case 'PORT_LOCKED':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-purple-400">
            <Lock className="w-3.5 h-3.5 shrink-0" />
            Admin Port Locked
          </span>
        );
    }
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
      {/* Sub-module Header */}
      <div className="p-5 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <Network className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span className="text-cyan-400 font-semibold">Equinix Fabric Interconnect Audit</span>
            <span aria-hidden="true">·</span>
            <span>Layer-1 Optical DOM &amp; IEEE 802.1AE MACsec Port Security</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">{metrics.totalCapacityGbps} Gbps Managed Fabric</span>
          </div>
          <h2 className="text-base font-bold text-slate-100">
            Colocation Cross-Connect Health, Fiber Latency &amp; Physical Port Security
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Continuously audits single-mode fiber cross-connects, QSFP28/QSFP-DD transceiver serial attestation, cage patch-panel tamper seals, and sub-10ms optical latency SLAs across Equinix PA4, FR5, AM5, LD8, DATA4, and Interxion MRS1/2.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="inline-flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs font-mono">
            <BellRing className="w-3.5 h-3.5 text-rose-400 shrink-0" />
            <span className="text-slate-400">EU Alert Ceiling:</span>
            <select
              value={latencyAlertThresholdMs}
              onChange={(e) => setLatencyAlertThresholdMs(Number(e.target.value))}
              aria-label="Configure EU cross-connect latency alert threshold"
              className="bg-transparent text-rose-300 font-semibold focus:outline-none cursor-pointer"
            >
              <option value={10} className="bg-slate-950">10.0 ms</option>
              <option value={15} className="bg-slate-950">15.0 ms (Default)</option>
              <option value={20} className="bg-slate-950">20.0 ms</option>
            </select>
          </div>

          <button
            type="button"
            onClick={handleSimulateLatencySpike}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/40 text-rose-200 text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap"
          >
            <Zap className="w-3.5 h-3.5" />
            Simulate &gt;15ms EU Spike
          </button>

          <button
            type="button"
            disabled={isAuditing}
            onClick={handleRunInterconnectSweep}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 disabled:opacity-50 border border-cyan-500/40 text-cyan-200 text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isAuditing ? 'animate-spin' : ''}`} />
            {isAuditing ? 'Probing Optical DOM...' : 'Audit All Cross-Connects'}
          </button>
        </div>
      </div>

      {/* Active >15ms European Inter-DC Latency Threshold Alert Banner */}
      {activeUnackedLatencyAlerts.length > 0 && (
        <div className="px-5 py-3.5 bg-rose-950/35 border-b border-rose-500/40 space-y-2.5">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs">
              <BellRing className="w-4 h-4 text-rose-400 shrink-0" />
              <span className="font-bold text-rose-300 uppercase tracking-wide font-mono">
                EU Inter-DC Latency Threshold Alert ({activeUnackedLatencyAlerts.length} Circuit
                {activeUnackedLatencyAlerts.length > 1 ? 's' : ''} &gt; {latencyAlertThresholdMs.toFixed(1)} ms)
              </span>
            </div>
            <button
              type="button"
              onClick={() =>
                setAcknowledgedAlertIds((prev) =>
                  Array.from(new Set([...prev, ...activeUnackedLatencyAlerts.map((l) => l.id)]))
                )
              }
              className="text-[11px] font-mono text-rose-300 hover:text-rose-100 underline cursor-pointer self-start md:self-auto"
            >
              Acknowledge Alert Banner
            </button>
          </div>

          <div className="divide-y divide-rose-500/20 border border-rose-500/30 rounded-lg bg-slate-950/70">
            {activeUnackedLatencyAlerts.map((breach) => (
              <div
                key={breach.id}
                className="px-3.5 py-2.5 flex flex-col lg:flex-row lg:items-center justify-between gap-2 text-xs"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 font-mono">
                    <span className="font-bold text-slate-100">{breach.circuitId}</span>
                    <span className="text-slate-400">·</span>
                    <span className="text-cyan-300">{breach.ibxSiteName}</span>
                    <span className="text-slate-400">·</span>
                    <span className="text-rose-400 font-bold tabular-nums">
                      {breach.latencyMs.toFixed(2)} ms (+{(breach.latencyMs - latencyAlertThresholdMs).toFixed(2)} ms over {latencyAlertThresholdMs.toFixed(1)} ms ceiling)
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400 truncate">
                    Peer: {breach.zSideTarget} · Active Path: {breach.activePathLabel}
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => setSelectedId(breach.id)}
                    className="px-2.5 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-[11px] font-medium cursor-pointer whitespace-nowrap"
                  >
                    Inspect Port
                  </button>
                  {breach.diverseBackupAvailable && (
                    <button
                      type="button"
                      onClick={() => handleFailoverDiversePath(breach)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-[11px] font-semibold cursor-pointer whitespace-nowrap"
                    >
                      <ArrowRightLeft className="w-3.5 h-3.5" />
                      Auto-Reroute Diverse Dark Fiber
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Inline KPI Metrics Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 border-b border-slate-800 bg-slate-950/40">
        <div className="p-4 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center justify-between">
            <span>Cross-Connect Health</span>
            <Cable className="w-3.5 h-3.5 text-emerald-400" />
          </div>
          <div className="text-lg font-bold font-mono tabular-nums text-slate-100">
            <span className="text-emerald-400">{metrics.nominal}</span>
            <span className="text-xs font-normal text-slate-400"> / {metrics.total} Nominal</span>
          </div>
          <div className="text-[11px] text-slate-400 font-mono tabular-nums">
            {metrics.degraded > 0 ? (
              <span className="text-amber-400">{metrics.degraded} optical attenuation</span>
            ) : (
              <span className="text-emerald-400">All optical budgets nominal</span>
            )}
          </div>
        </div>

        <div className="p-4 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center justify-between">
            <span>Mean Fabric RTT Latency</span>
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
          </div>
          <div className="text-lg font-bold font-mono tabular-nums text-slate-100">
            {metrics.avgLatency.toFixed(2)}
            <span className="text-xs font-normal text-slate-400 ml-1">ms</span>
          </div>
          <div className="text-[11px] text-slate-400">
            5 European IBX &amp; Carrier Hubs
          </div>
        </div>

        <div className="p-4 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center justify-between">
            <span>Physical Port Security</span>
            <ShieldCheck className="w-3.5 h-3.5 text-rose-400" />
          </div>
          <div className="text-lg font-bold font-mono tabular-nums text-slate-100">
            {metrics.portAlerts > 0 ? (
              <span className="text-rose-400">{metrics.portAlerts} Alert</span>
            ) : (
              <span className="text-emerald-400">0 Alerts</span>
            )}
            <span className="text-xs font-normal text-slate-400 ml-2">
              {metrics.locked > 0 ? `· ${metrics.locked} locked` : '· DOM verified'}
            </span>
          </div>
          <div className="text-[11px] text-slate-400">
            Transceiver Serial &amp; Patch Seal
          </div>
        </div>

        <div className="p-4 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center justify-between">
            <span>IEEE 802.1AE MACsec</span>
            <KeyRound className="w-3.5 h-3.5 text-emerald-400" />
          </div>
          <div className="text-lg font-bold font-mono tabular-nums text-slate-100">
            {metrics.macsecProtected}
            <span className="text-xs font-normal text-slate-400"> / {metrics.total} Encrypted</span>
          </div>
          <div className="text-[11px] text-slate-400">
            AES-256-GCM-XPN Wire-Speed
          </div>
        </div>
      </div>

      {/* Filter Toolbar & Action Confirmation */}
      <div className="px-5 py-3 border-b border-slate-800 bg-slate-950/60 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search circuit ID, IBX, serial..."
              className="pl-8 pr-3 py-1.5 bg-slate-900 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/60 w-56"
            />
          </div>

          <select
            value={siteFilter}
            onChange={(e) => setSiteFilter(e.target.value)}
            aria-label="Filter Equinix Fabric by colocation site"
            className="px-2.5 py-1.5 bg-slate-900 border border-slate-800 rounded-lg text-xs text-slate-300 focus:outline-none focus:border-cyan-500/60"
          >
            <option value="ALL">All Colocation Sites</option>
            <option value="PA4">Equinix PA4 (Paris)</option>
            <option value="FR5">Equinix FR5 (Frankfurt)</option>
            <option value="AM5">Equinix AM5 (Amsterdam)</option>
            <option value="LD8">Equinix LD8 (London)</option>
            <option value="MRS2">Interxion MRS1/2 (Marseille)</option>
          </select>

          <select
            value={healthFilter}
            onChange={(e) => setHealthFilter(e.target.value)}
            aria-label="Filter Equinix Fabric by health status"
            className="px-2.5 py-1.5 bg-slate-900 border border-slate-800 rounded-lg text-xs text-slate-300 focus:outline-none focus:border-cyan-500/60"
          >
            <option value="ALL">All Health States</option>
            <option value="NOMINAL">Nominal</option>
            <option value="LATENCY_THRESHOLD_ALERT">&gt;{latencyAlertThresholdMs}ms Latency Breach</option>
            <option value="OPTICAL_DEGRADED">Optical Degraded</option>
            <option value="PORT_SECURITY_ALERT">Port Security Alert</option>
            <option value="PORT_LOCKED">Admin Port Locked</option>
          </select>
        </div>

        {actionNotice && (
          <div className="inline-flex items-center gap-1.5 text-xs text-emerald-400 font-medium">
            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
            <span>{actionNotice}</span>
          </div>
        )}
      </div>

      {/* Main Split: Cross-Connect Audit Table (Left) + Physical Port & Latency Inspector (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 divide-y xl:divide-y-0 xl:divide-x divide-slate-800">
        {/* Left: Cross-Connect Ledger */}
        <div className="xl:col-span-7 overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                <th className="py-2.5 px-4">IBX Site &amp; Circuit ID</th>
                <th className="py-2.5 px-3">A-Side / Z-Side Peer</th>
                <th className="py-2.5 px-3 text-right">Latency / Rx</th>
                <th className="py-2.5 px-3">Port Security</th>
                <th className="py-2.5 px-4 text-right">Health</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filteredLinks.map((link) => {
                const isSelected = selectedLink?.id === link.id;
                const serialMismatch =
                  link.transceiverSerialObserved !== link.transceiverSerialExpected;
                const latencyBreach = link.latencyMs > link.slaLatencyMs;
                const rxBreach = link.rxPowerDbm < link.rxMinThresholdDbm;

                return (
                  <tr
                    key={link.id}
                    onClick={() => setSelectedId(link.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-slate-800/75' : 'hover:bg-slate-800/35'
                    }`}
                  >
                    <td className="py-3 px-4 align-top">
                      <div className="font-mono font-semibold text-slate-100">{link.circuitId}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {link.ibxSiteName} · {link.metroCity}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500">
                        {link.patchPanelPort}
                      </div>
                    </td>

                    <td className="py-3 px-3 align-top">
                      <div className="font-mono text-cyan-300 text-[11px]">{link.aSideAppliance}</div>
                      <div className="text-slate-300 truncate max-w-[220px] mt-0.5" title={link.zSideTarget}>
                        {link.zSideTarget}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 tabular-nums">
                        {link.lineRateGbps}G · {link.utilizationPct}% load
                      </div>
                    </td>

                    <td className="py-3 px-3 text-right font-mono tabular-nums align-top whitespace-nowrap">
                      <div className={latencyBreach ? 'text-amber-400 font-semibold' : 'text-slate-200'}>
                        {link.latencyMs.toFixed(2)} ms
                      </div>
                      <div className={`text-[11px] ${rxBreach ? 'text-amber-400 font-semibold' : 'text-slate-400'}`}>
                        Rx {link.rxPowerDbm.toFixed(1)} dBm
                      </div>
                      <div className="text-[10px] text-slate-500">SLA &le; {link.slaLatencyMs} ms</div>
                    </td>

                    <td className="py-3 px-3 align-top">
                      <div
                        className={`text-[11px] font-semibold ${
                          link.macsecStatus === 'AES-256-GCM-XPN Active'
                            ? 'text-emerald-400'
                            : link.macsecStatus === 'Rekey Drift Warning'
                            ? 'text-rose-400'
                            : 'text-purple-400'
                        }`}
                      >
                        {link.macsecStatus === 'AES-256-GCM-XPN Active'
                          ? 'MACsec 256 OK'
                          : link.macsecStatus === 'Rekey Drift Warning'
                          ? 'MACsec Drift'
                          : 'Locked'}
                      </div>
                      <div
                        className={`text-[11px] font-mono mt-0.5 ${
                          serialMismatch ? 'text-rose-400 font-semibold' : 'text-slate-400'
                        }`}
                      >
                        {serialMismatch ? 'SFP Serial Mismatch' : 'DOM Serial OK'}
                      </div>
                    </td>

                    <td className="py-3 px-4 text-right align-top whitespace-nowrap">
                      {renderHealthStatus(link.healthStatus)}
                    </td>
                  </tr>
                );
              })}

              {filteredLinks.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-400">
                    No Equinix Fabric cross-connects match your current filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>

          {/* Fiber Latency vs SLA Bar Chart */}
          <div className="p-4 border-t border-slate-800 bg-slate-950/30 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                <Radio className="w-3.5 h-3.5 text-cyan-400" />
                Live Interconnect RTT Latency Across Managed Sites (ms)
              </span>
              <span className="text-[11px] font-mono text-rose-400 tabular-nums">
                Crimson line = {latencyAlertThresholdMs.toFixed(1)} ms EU Inter-DC Alert Ceiling
              </span>
            </div>
            <div className="h-[155px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={latencyChartData} margin={{ top: 10, right: 12, left: -16, bottom: 2 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                  <XAxis
                    dataKey="name"
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'JetBrains Mono, monospace' }}
                  />
                  <YAxis
                    stroke="#64748b"
                    unit="ms"
                    domain={[0, (dataMax: number) => Math.max(20, Math.ceil(dataMax + 3))]}
                    tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'JetBrains Mono, monospace' }}
                  />
                  <ReferenceLine
                    y={latencyAlertThresholdMs}
                    stroke="#f43f5e"
                    strokeWidth={1.5}
                    strokeDasharray="4 4"
                    label={{
                      value: `${latencyAlertThresholdMs}ms Alert`,
                      position: 'insideTopRight',
                      fill: '#fb7185',
                      fontSize: 10,
                      fontFamily: 'JetBrains Mono, monospace',
                    }}
                  />
                  <Tooltip
                    cursor={{ fill: 'rgba(51, 65, 85, 0.25)' }}
                    contentStyle={{
                      backgroundColor: '#020617',
                      borderColor: '#334155',
                      borderRadius: '0.5rem',
                      fontSize: '11px',
                      fontFamily: 'JetBrains Mono, monospace',
                    }}
                  />
                  <Bar
                    dataKey="latencyMs"
                    name="RTT Latency (ms)"
                    radius={[4, 4, 0, 0]}
                    barSize={22}
                    onClick={(data) => {
                      if (data && typeof data.id === 'string') setSelectedId(data.id);
                    }}
                    className="cursor-pointer"
                  >
                    {latencyChartData.map((entry) => (
                      <Cell
                        key={entry.id}
                        fill={entry.color}
                        fillOpacity={entry.id === selectedLink?.id ? 1 : 0.78}
                        stroke={entry.id === selectedLink?.id ? '#f8fafc' : 'none'}
                        strokeWidth={entry.id === selectedLink?.id ? 1.5 : 0}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {/* Right: Selected Cross-Connect Optical & Physical Port Security Inspector */}
        {selectedLink && (
          <div className="xl:col-span-5 p-5 space-y-4">
            <div className="flex items-start justify-between gap-3 pb-3 border-b border-slate-800">
              <div className="space-y-1 min-w-0">
                <div className="text-xs font-mono text-slate-400">
                  {selectedLink.ibxSiteCode} · {selectedLink.cageId} · {selectedLink.fabricServiceType}
                </div>
                <h3 className="text-base font-bold text-slate-100 font-mono">
                  {selectedLink.circuitId}
                </h3>
                <p className="text-xs text-slate-400">
                  {selectedLink.ibxSiteName} ({selectedLink.metroCity})
                </p>
              </div>
              <div className="shrink-0 pt-0.5">{renderHealthStatus(selectedLink.healthStatus)}</div>
            </div>

            {/* Demarc & Routing Specs */}
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
                <div className="text-slate-500">Patch Panel Demarc</div>
                <div className="font-mono text-slate-200">{selectedLink.patchPanelPort}</div>
              </div>
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
                <div className="text-slate-500">Optical Fiber Media</div>
                <div className="font-mono text-slate-200">{selectedLink.fiberMedia}</div>
              </div>
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
                <div className="text-slate-500">Local Appliance Port</div>
                <div className="font-mono text-cyan-300 flex items-center gap-1.5">
                  <Server className="w-3 h-3 shrink-0" />
                  <span className="truncate">{selectedLink.aSideAppliance}</span>
                </div>
              </div>
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
                <div className="text-slate-500">Active Conduit Path</div>
                <div className="text-slate-200 truncate" title={selectedLink.activePathLabel}>
                  {selectedLink.activePathLabel}
                </div>
              </div>
            </div>

            {/* Optical DOM & Latency Telemetry */}
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2.5 text-xs">
              <div className="flex items-center justify-between font-semibold text-slate-200">
                <span>Layer-1 Optical DOM &amp; Latency Telemetry</span>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                  BER {selectedLink.bitErrorRate}
                </span>
              </div>
              <div className="grid grid-cols-3 gap-2 font-mono tabular-nums text-[11px]">
                <div className="bg-slate-900 border border-slate-800 rounded p-2">
                  <div className="text-slate-500">RTT / SLA</div>
                  <div
                    className={`font-semibold mt-0.5 ${
                      selectedLink.latencyMs > selectedLink.slaLatencyMs
                        ? 'text-amber-400'
                        : 'text-emerald-400'
                    }`}
                  >
                    {selectedLink.latencyMs.toFixed(2)} / {selectedLink.slaLatencyMs} ms
                  </div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded p-2">
                  <div className="text-slate-500">Tx Optical</div>
                  <div className="text-slate-200 font-semibold mt-0.5">
                    {selectedLink.txPowerDbm.toFixed(1)} dBm
                  </div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded p-2">
                  <div className="text-slate-500">Rx Optical</div>
                  <div
                    className={`font-semibold mt-0.5 ${
                      selectedLink.rxPowerDbm < selectedLink.rxMinThresholdDbm
                        ? 'text-amber-400'
                        : 'text-emerald-400'
                    }`}
                  >
                    {selectedLink.rxPowerDbm.toFixed(1)} dBm
                  </div>
                </div>
              </div>
            </div>

            {/* Physical Port Security Attestation */}
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2.5 text-xs">
              <div className="font-semibold text-slate-200 flex items-center justify-between">
                <span>Physical Port Security &amp; Transceiver Attestation</span>
                <span className="font-mono text-[11px] text-slate-500">
                  {selectedLink.lastAuditedUtc}
                </span>
              </div>

              <div className="space-y-2 text-[11px] font-mono">
                <div className="flex items-center justify-between bg-slate-900 px-2.5 py-1.5 rounded border border-slate-800">
                  <span className="text-slate-400">IEEE 802.1AE MACsec</span>
                  <span
                    className={
                      selectedLink.macsecStatus === 'AES-256-GCM-XPN Active'
                        ? 'text-emerald-400 font-semibold'
                        : selectedLink.macsecStatus === 'Rekey Drift Warning'
                        ? 'text-rose-400 font-semibold'
                        : 'text-purple-400 font-semibold'
                    }
                  >
                    {selectedLink.macsecStatus}
                  </span>
                </div>

                <div className="flex items-center justify-between bg-slate-900 px-2.5 py-1.5 rounded border border-slate-800">
                  <span className="text-slate-400">Cage Patch-Panel Seal</span>
                  <span
                    className={
                      selectedLink.cageTamperSeal === 'SEALED'
                        ? 'text-emerald-400 font-semibold'
                        : 'text-rose-400 font-semibold'
                    }
                  >
                    {selectedLink.cageTamperSeal === 'SEALED'
                      ? 'Tamper Seal Intact'
                      : 'Cabinet Opened — Audit Required'}
                  </span>
                </div>

                <div className="flex items-center justify-between bg-slate-900 px-2.5 py-1.5 rounded border border-slate-800">
                  <span className="text-slate-400">802.1X / BPDU Guard</span>
                  <span
                    className={
                      selectedLink.dot1xBpduGuard === 'ENFORCED'
                        ? 'text-emerald-400 font-semibold'
                        : 'text-rose-400 font-semibold'
                    }
                  >
                    {selectedLink.dot1xBpduGuard}
                  </span>
                </div>

                <div
                  className={`px-2.5 py-2 rounded border space-y-1 ${
                    selectedLink.transceiverSerialObserved === selectedLink.transceiverSerialExpected
                      ? 'bg-slate-900 border-slate-800'
                      : 'bg-rose-950/30 border-rose-500/40'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">Golden Transceiver Serial</span>
                    <span className="text-slate-200">{selectedLink.transceiverSerialExpected}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">Observed DOM Serial</span>
                    <span
                      className={
                        selectedLink.transceiverSerialObserved ===
                        selectedLink.transceiverSerialExpected
                          ? 'text-emerald-400 font-semibold'
                          : 'text-rose-300 font-semibold'
                      }
                    >
                      {selectedLink.transceiverSerialObserved}
                    </span>
                  </div>
                </div>
              </div>
            </div>

            {/* Actionable Remediation Controls */}
            <div className="flex flex-wrap items-center gap-2 pt-1">
              {selectedLink.healthStatus === 'PORT_SECURITY_ALERT' && (
                <button
                  type="button"
                  onClick={() => handleRemediatePortSecurity(selectedLink)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold transition-colors cursor-pointer"
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  Re-Key MACsec &amp; Verify Transceiver
                </button>
              )}

              {(selectedLink.healthStatus === 'OPTICAL_DEGRADED' ||
                selectedLink.healthStatus === 'LATENCY_THRESHOLD_ALERT' ||
                selectedLink.latencyMs > latencyAlertThresholdMs) &&
                selectedLink.diverseBackupAvailable && (
                  <button
                    type="button"
                    onClick={() => handleFailoverDiversePath(selectedLink)}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-semibold transition-colors cursor-pointer"
                  >
                    <ArrowRightLeft className="w-3.5 h-3.5" />
                    Failover to Diverse Dark Fiber
                  </button>
                )}

              <button
                type="button"
                onClick={() => handleTogglePortLock(selectedLink)}
                className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${
                  selectedLink.healthStatus === 'PORT_LOCKED'
                    ? 'bg-purple-500/20 hover:bg-purple-500/30 border-purple-500/40 text-purple-200'
                    : 'bg-slate-950 hover:bg-rose-950/40 border-slate-700 hover:border-rose-500/40 text-slate-300 hover:text-rose-300'
                }`}
              >
                {selectedLink.healthStatus === 'PORT_LOCKED' ? (
                  <>
                    <Unlock className="w-3.5 h-3.5" />
                    Unlock Physical Port
                  </>
                ) : (
                  <>
                    <Lock className="w-3.5 h-3.5" />
                    Admin Lock Port
                  </>
                )}
              </button>
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
