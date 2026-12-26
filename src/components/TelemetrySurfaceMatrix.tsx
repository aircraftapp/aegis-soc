import React, { useState, useMemo, useEffect } from 'react';
import { 
  ShieldAlert, 
  Activity, 
  Layers, 
  Filter, 
  Search, 
  AlertTriangle, 
  CheckCircle2, 
  Flame, 
  Zap, 
  Server, 
  ArrowUpDown, 
  Maximize2, 
  X,
  ExternalLink,
  ChevronRight,
  Shield,
  Cpu,
  Clock,
  Radio,
  Download,
  SlidersHorizontal,
  Check,
  RotateCcw,
  Sparkles,
  Info,
  Sliders,
  FileSpreadsheet,
  Terminal,
  Copy,
  FileJson,
  Radar,
  Eye,
  EyeOff,
  Crosshair
} from 'lucide-react';
import { TelemetryEvent, EventSeverity } from '../types/security';
import { ObservabilityTelemetryIntegrationsHub } from './ObservabilityTelemetryIntegrationsHub';

interface TelemetrySurfaceMatrixProps {
  telemetryEvents: TelemetryEvent[];
  onSelectEvent?: (event: TelemetryEvent) => void;
  onFilterByPlatform?: (platform: string) => void;
  onQuarantineIp?: (ip: string) => void;
}

export type MatrixPlatform = 
  | 'OpenBSD' 
  | 'FreeBSD' 
  | 'Linux' 
  | 'PaloAlto' 
  | 'Fortinet' 
  | 'Cisco' 
  | 'OT_ICS' 
  | 'EDR';

export type WarningColorTheme = 'amber' | 'yellow' | 'orange';
export type CriticalColorTheme = 'red' | 'rose' | 'crimson' | 'purple';

interface PlatformMeta {
  key: MatrixPlatform;
  label: string;
  osFamily: string;
  engine: string;
  iconName: string;
  purdueLevel: string;
}

const PLATFORMS: PlatformMeta[] = [
  { key: 'OpenBSD', label: 'OpenBSD', osFamily: 'OpenBSD 7.6', engine: 'PF Packet Filter & pflog', iconName: 'Shield', purdueLevel: 'Level 4 / Edge' },
  { key: 'FreeBSD', label: 'FreeBSD', osFamily: 'FreeBSD 14.1', engine: 'IPFW & Dummynet Traffic Shaper', iconName: 'Server', purdueLevel: 'Level 3.5 / Core' },
  { key: 'Linux', label: 'Linux eBPF', osFamily: 'Linux 6.8', engine: 'nftables & XDP Kernel Bypass', iconName: 'Cpu', purdueLevel: 'Level 3 / Kubernetes' },
  { key: 'PaloAlto', label: 'Palo Alto', osFamily: 'PAN-OS 11.1', engine: 'App-ID & Threat Prevention DAG', iconName: 'Shield', purdueLevel: 'Level 4 / Perimeter' },
  { key: 'Fortinet', label: 'Fortinet', osFamily: 'FortiOS 7.4', engine: 'FortiGate Rugged ASIC IPS', iconName: 'Shield', purdueLevel: 'Level 3 / Plant DMZ' },
  { key: 'Cisco', label: 'Cisco Firepower', osFamily: 'FTD 7.3', engine: 'Snort 3 Industrial Engine', iconName: 'Radio', purdueLevel: 'Level 3 / Operations' },
  { key: 'OT_ICS', label: 'Industrial OT/ICS', osFamily: 'Tofino / SCALANCE', engine: 'Hirschmann & Siemens DPI Filter', iconName: 'Zap', purdueLevel: 'Level 1-2 / SCADA' },
  { key: 'EDR', label: 'EDR / XDR Nodes', osFamily: 'Multi-OS Fleet', engine: 'Capsicum, Auditd, Sysmon & LSM', iconName: 'Activity', purdueLevel: 'Host Workstations' },
];

const SEVERITIES: { key: EventSeverity; label: string; badgeColor: string; headerColor: string }[] = [
  { key: 'critical', label: 'Critical', badgeColor: 'bg-red-950 text-red-300 border-red-800', headerColor: 'text-red-400' },
  { key: 'high', label: 'High', badgeColor: 'bg-amber-950 text-amber-300 border-amber-800', headerColor: 'text-amber-400' },
  { key: 'medium', label: 'Medium', badgeColor: 'bg-yellow-950 text-yellow-300 border-yellow-800', headerColor: 'text-yellow-400' },
  { key: 'low', label: 'Low', badgeColor: 'bg-blue-950 text-blue-300 border-blue-800', headerColor: 'text-blue-400' },
  { key: 'info', label: 'Info / Pass', badgeColor: 'bg-slate-900 text-slate-300 border-slate-700', headerColor: 'text-emerald-400' },
];

export const TelemetrySurfaceMatrix: React.FC<TelemetrySurfaceMatrixProps> = ({
  telemetryEvents,
  onSelectEvent,
  onFilterByPlatform,
  onQuarantineIp,
}) => {
  // Focused Event Detail Side-Panel State
  const [selectedCell, setSelectedCell] = useState<{ platform: MatrixPlatform; severity: EventSeverity } | null>(null);
  const [timeWindow, setTimeWindow] = useState<'all' | '10m' | '1h'>('all');
  const [searchFilter, setSearchFilter] = useState('');
  const [actionFilter, setActionFilter] = useState<'ALL' | 'BLOCK' | 'PASS' | 'ALERT' | 'QUARANTINE'>('ALL');
  const [activeLogTab, setActiveLogTab] = useState<'formatted' | 'raw_json'>('formatted');
  const [copiedLogId, setCopiedLogId] = useState<string | null>(null);
  
  // Custom Color-Coded Thresholds State for anomalyDelta
  const [warningThreshold, setWarningThreshold] = useState<number>(2.0);
  const [criticalThreshold, setCriticalThreshold] = useState<number>(3.0);
  const [warningTheme, setWarningTheme] = useState<WarningColorTheme>('amber');
  const [criticalTheme, setCriticalTheme] = useState<CriticalColorTheme>('red');
  const [isConfigOpen, setIsConfigOpen] = useState<boolean>(false);
  const [csvNotice, setCsvNotice] = useState<string | null>(null);

  // Interactive Anomaly Pulse Overlay & High-Performance CSS Packet Spike Particle State
  const [isOverlayActive, setIsOverlayActive] = useState<boolean>(true);
  const [overlayMode, setOverlayMode] = useState<'all' | 'critical_only'>('all');
  const [isSpikeParticlesEnabled, setIsSpikeParticlesEnabled] = useState<boolean>(true);
  const [liveSpikeCells, setLiveSpikeCells] = useState<Record<string, { severity: 'critical' | 'warning'; kpps: number }>>({});

  // Trigger a live packet inspection spike burst across high-impact platform cells
  const handleTriggerInspectionSpike = () => {
    const burstTargets: Array<{ key: string; severity: 'critical' | 'warning'; kpps: number }> = [
      { key: 'OpenBSD_critical', severity: 'critical', kpps: 412.8 },
      { key: 'Linux_high', severity: 'warning', kpps: 286.4 },
      { key: 'OT_ICS_critical', severity: 'critical', kpps: 194.2 },
      { key: 'PaloAlto_high', severity: 'warning', kpps: 338.5 },
    ];
    const next: Record<string, { severity: 'critical' | 'warning'; kpps: number }> = {};
    burstTargets.forEach((t) => {
      next[t.key] = { severity: t.severity, kpps: t.kpps };
    });
    setLiveSpikeCells(next);
    setIsSpikeParticlesEnabled(true);
    setCsvNotice('Live packet inspection spike active (1.23M pps across 4 DPI layers)');
    setTimeout(() => setCsvNotice(null), 3500);
    setTimeout(() => setLiveSpikeCells({}), 7000);
  };

  // Precomputed GPU-composited CSS particle vectors (zero layout thrash)
  const CRITICAL_PARTICLE_VECTORS = [
    { left: '16%', dx: '-10px', dy: '-34px', dur: '1.15s', delay: '0s' },
    { left: '30%', dx: '-4px', dy: '-38px', dur: '1.35s', delay: '-0.28s' },
    { left: '46%', dx: '2px', dy: '-42px', dur: '1.05s', delay: '-0.54s' },
    { left: '62%', dx: '6px', dy: '-36px', dur: '1.28s', delay: '-0.78s' },
    { left: '76%', dx: '11px', dy: '-32px', dur: '1.18s', delay: '-0.41s' },
    { left: '86%', dx: '8px', dy: '-28px', dur: '1.42s', delay: '-0.92s' },
  ];

  const WARNING_PARTICLE_VECTORS = [
    { left: '22%', dx: '-6px', dy: '-28px', dur: '1.45s', delay: '0s' },
    { left: '45%', dx: '0px', dy: '-32px', dur: '1.30s', delay: '-0.45s' },
    { left: '68%', dx: '5px', dy: '-30px', dur: '1.52s', delay: '-0.85s' },
    { left: '82%', dx: '8px', dy: '-25px', dur: '1.38s', delay: '-0.22s' },
  ];

  // Close side-panel on Escape key
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setSelectedCell(null);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  // Map events to platform groups (accounting for OT/ICS events that may be tagged in device or message)
  const normalizedEvents = useMemo(() => {
    return telemetryEvents.map(evt => {
      let plat: MatrixPlatform = 'Linux';
      const p = evt.platform;
      const dev = (evt.device || '').toLowerCase();
      const msg = (evt.message || '').toLowerCase();

      if (p === 'OpenBSD' || dev.includes('obsd') || dev.includes('pf')) plat = 'OpenBSD';
      else if (p === 'FreeBSD' || dev.includes('fbsd') || dev.includes('ipfw')) plat = 'FreeBSD';
      else if (dev.includes('tofino') || dev.includes('scalance') || dev.includes('scada') || dev.includes('plc') || msg.includes('modbus') || msg.includes('dnp3')) plat = 'OT_ICS';
      else if (p === 'PaloAlto' || dev.includes('pa-') || dev.includes('pan')) plat = 'PaloAlto';
      else if (p === 'Fortinet' || dev.includes('forti')) plat = 'Fortinet';
      else if (p === 'Cisco' || dev.includes('cisco')) plat = 'Cisco';
      else if (p === 'EDR' || dev.includes('edr') || dev.includes('worker') || dev.includes('sensor')) plat = 'EDR';
      else plat = 'Linux';

      return {
        ...evt,
        matrixPlatform: plat,
      };
    });
  }, [telemetryEvents]);

  // Compute Matrix Aggregations: platform x severity -> events[]
  const matrixData = useMemo(() => {
    const data: Record<string, (TelemetryEvent & { matrixPlatform: MatrixPlatform })[]> = {};

    PLATFORMS.forEach(p => {
      SEVERITIES.forEach(s => {
        data[`${p.key}_${s.key}`] = [];
      });
    });

    normalizedEvents.forEach(evt => {
      const key = `${evt.matrixPlatform}_${evt.severity}`;
      if (data[key]) {
        data[key].push(evt);
      }
    });

    return data;
  }, [normalizedEvents]);

  // Overall Surface Health Score (0-100) dynamically impacted by custom anomaly thresholds
  const surfaceStats = useMemo(() => {
    const total = normalizedEvents.length || 1;
    const criticals = normalizedEvents.filter(e => e.severity === 'critical').length;
    const highs = normalizedEvents.filter(e => e.severity === 'high').length;
    const blocked = normalizedEvents.filter(e => e.action === 'BLOCK' || e.action === 'QUARANTINE').length;

    // Custom threshold breaches across the whole surface
    const warningAnomalies = normalizedEvents.filter(e => (e.anomalyDelta || 0) >= warningThreshold && (e.anomalyDelta || 0) < criticalThreshold).length;
    const criticalAnomalies = normalizedEvents.filter(e => (e.anomalyDelta || 0) >= criticalThreshold).length;

    // Penalty formula incorporating user-defined anomaly thresholds
    const severityPenalty = (criticals * 10) + (highs * 3);
    const anomalyPenalty = (criticalAnomalies * 8) + (warningAnomalies * 2);
    const totalPenalty = Math.min(88, severityPenalty + anomalyPenalty);
    const healthScore = Math.max(12, 100 - totalPenalty);

    return {
      total,
      criticals,
      highs,
      blocked,
      warningAnomalies,
      criticalAnomalies,
      blockRate: Math.round((blocked / total) * 100),
      healthScore,
    };
  }, [normalizedEvents, warningThreshold, criticalThreshold]);

  // Style generators for customizable warning and critical themes
  const getThemeClasses = useMemo(() => {
    const warnMap: Record<WarningColorTheme, { border: string; bg: string; text: string; glow: string; badge: string; label: string }> = {
      amber: {
        border: 'border-amber-500/80',
        bg: 'bg-amber-950/70',
        text: 'text-amber-200',
        glow: 'shadow-[0_0_12px_rgba(245,158,11,0.35)]',
        badge: 'bg-amber-900/80 text-amber-200 border-amber-600',
        label: 'Amber Gold',
      },
      yellow: {
        border: 'border-yellow-400/90',
        bg: 'bg-yellow-950/70',
        text: 'text-yellow-100',
        glow: 'shadow-[0_0_12px_rgba(234,179,8,0.4)]',
        badge: 'bg-yellow-900/80 text-yellow-200 border-yellow-500',
        label: 'Solar Yellow',
      },
      orange: {
        border: 'border-orange-500/90',
        bg: 'bg-orange-950/70',
        text: 'text-orange-200',
        glow: 'shadow-[0_0_12px_rgba(249,115,22,0.4)]',
        badge: 'bg-orange-900/80 text-orange-200 border-orange-600',
        label: 'Blaze Orange',
      },
    };

    const critMap: Record<CriticalColorTheme, { border: string; bg: string; text: string; glow: string; badge: string; ping: string; label: string }> = {
      red: {
        border: 'border-red-500',
        bg: 'bg-red-950/80',
        text: 'text-red-200',
        glow: 'shadow-[0_0_16px_rgba(239,68,68,0.5)]',
        badge: 'bg-red-900/90 text-red-100 border-red-500',
        ping: 'bg-red-500',
        label: 'Cyber Red',
      },
      rose: {
        border: 'border-rose-500',
        bg: 'bg-rose-950/80',
        text: 'text-rose-200',
        glow: 'shadow-[0_0_16px_rgba(244,63,94,0.5)]',
        badge: 'bg-rose-900/90 text-rose-100 border-rose-500',
        ping: 'bg-rose-500',
        label: 'Neon Rose',
      },
      crimson: {
        border: 'border-red-600',
        bg: 'bg-red-950/90',
        text: 'text-red-100',
        glow: 'shadow-[0_0_18px_rgba(220,38,38,0.65)]',
        badge: 'bg-red-950 text-red-200 border-red-600',
        ping: 'bg-red-400',
        label: 'Deep Crimson',
      },
      purple: {
        border: 'border-purple-500',
        bg: 'bg-purple-950/85',
        text: 'text-purple-200',
        glow: 'shadow-[0_0_16px_rgba(168,85,247,0.5)]',
        badge: 'bg-purple-900/90 text-purple-100 border-purple-500',
        ping: 'bg-purple-400',
        label: 'Ultra Violet',
      },
    };

    return {
      warn: warnMap[warningTheme],
      crit: critMap[criticalTheme],
    };
  }, [warningTheme, criticalTheme]);

  // Evaluate Cell Health & Anomaly status based on user thresholds
  const evaluateCellHealth = (events: TelemetryEvent[]) => {
    if (events.length === 0) return { status: 'empty' as const, maxDelta: 0, avgDelta: 0, criticalCount: 0, warningCount: 0 };
    
    let maxDelta = 0;
    let sumDelta = 0;
    let criticalCount = 0;
    let warningCount = 0;

    events.forEach(e => {
      const d = e.anomalyDelta || 0;
      if (d > maxDelta) maxDelta = d;
      sumDelta += d;
      if (d >= criticalThreshold) {
        criticalCount++;
      } else if (d >= warningThreshold) {
        warningCount++;
      }
    });

    const avgDelta = parseFloat((sumDelta / events.length).toFixed(2));

    if (criticalCount > 0 || maxDelta >= criticalThreshold) {
      return { status: 'critical' as const, maxDelta, avgDelta, criticalCount, warningCount };
    }
    if (warningCount > 0 || maxDelta >= warningThreshold) {
      return { status: 'warning' as const, maxDelta, avgDelta, criticalCount, warningCount };
    }
    return { status: 'nominal' as const, maxDelta, avgDelta, criticalCount, warningCount };
  };

  // Helper to get heat color for a matrix cell with custom user thresholds
  const getCellHeatStyle = (count: number, severity: EventSeverity, health: ReturnType<typeof evaluateCellHealth>) => {
    if (count === 0) {
      return 'bg-slate-950/60 border-slate-900 text-slate-600 hover:border-slate-800';
    }

    // Custom threshold overrides take precedence for visual health alerts with subtle pulse animation
    if (health.status === 'critical') {
      return `${getThemeClasses.crit.bg} ${getThemeClasses.crit.border} ${getThemeClasses.crit.text} ${getThemeClasses.crit.glow} ring-2 ring-red-500/80 animate-[pulse_1.8s_cubic-bezier(0.4,0,0.6,1)_infinite]`;
    }

    if (health.status === 'warning') {
      return `${getThemeClasses.warn.bg} ${getThemeClasses.warn.border} ${getThemeClasses.warn.text} ${getThemeClasses.warn.glow} ring-1 ring-amber-400/50`;
    }

    // Default severity fallback when no custom anomaly threshold is tripped
    if (severity === 'critical') {
      return 'bg-red-950/60 border-red-800/80 text-red-300 hover:border-red-600';
    }
    if (severity === 'high') {
      return 'bg-amber-950/60 border-amber-800/80 text-amber-300 hover:border-amber-600';
    }
    if (severity === 'medium') {
      return 'bg-yellow-950/40 border-yellow-800/70 text-yellow-300 hover:border-yellow-600';
    }
    if (severity === 'low') {
      return 'bg-blue-950/40 border-blue-800/70 text-blue-300 hover:border-blue-600';
    }
    return 'bg-emerald-950/30 border-emerald-900/60 text-emerald-300 hover:border-emerald-700';
  };

  // Compute Anomaly Pulse Overlay classes for cells
  const getCellOverlayPulseClasses = (health: ReturnType<typeof evaluateCellHealth>) => {
    if (!isOverlayActive) return '';

    if (health.status === 'critical') {
      return 'ring-2 ring-red-500 shadow-[0_0_18px_rgba(239,68,68,0.55)] animate-pulse';
    }
    if (health.status === 'warning' && overlayMode === 'all') {
      return 'ring-2 ring-amber-500/80 shadow-[0_0_14px_rgba(245,158,11,0.45)] animate-pulse';
    }
    return '';
  };

  // Count total cells breaching thresholds across the board
  const anomalyOverlayStats = useMemo<{
    criticalCells: number;
    warningCells: number;
    totalBreachingCells: number;
    highestDelta: number;
    highestCell: { platform: MatrixPlatform; severity: EventSeverity; delta: number } | null;
  }>(() => {
    let criticalCells = 0;
    let warningCells = 0;
    let highestDelta = 0;
    let highestCell: { platform: MatrixPlatform; severity: EventSeverity; delta: number } | null = null;

    PLATFORMS.forEach(p => {
      SEVERITIES.forEach(s => {
        const evts = matrixData[`${p.key}_${s.key}`] || [];
        const health = evaluateCellHealth(evts);
        if (health.status === 'critical') {
          criticalCells++;
        } else if (health.status === 'warning') {
          warningCells++;
        }
        if (health.maxDelta > highestDelta) {
          highestDelta = health.maxDelta;
          highestCell = { platform: p.key, severity: s.key, delta: health.maxDelta };
        }
      });
    });

    return {
      criticalCells,
      warningCells,
      totalBreachingCells: criticalCells + warningCells,
      highestDelta,
      highestCell,
    };
  }, [matrixData, warningThreshold, criticalThreshold]);

  // Preset Handlers
  const handleApplyPreset = (preset: 'strict' | 'standard' | 'high_tolerance') => {
    if (preset === 'strict') {
      setWarningThreshold(1.5);
      setCriticalThreshold(2.5);
      setWarningTheme('orange');
      setCriticalTheme('red');
    } else if (preset === 'standard') {
      setWarningThreshold(2.0);
      setCriticalThreshold(3.0);
      setWarningTheme('amber');
      setCriticalTheme('red');
    } else {
      setWarningThreshold(3.0);
      setCriticalThreshold(4.5);
      setWarningTheme('yellow');
      setCriticalTheme('purple');
    }
  };

  const handleResetThresholds = () => {
    setWarningThreshold(2.0);
    setCriticalThreshold(3.0);
    setWarningTheme('amber');
    setCriticalTheme('red');
  };

  // CSV Audit Export Functionality
  const handleDownloadCsv = () => {
    const timestamp = new Date().toISOString();
    const cleanTime = timestamp.replace(/[:.]/g, '-');
    const filename = `telemetry-surface-matrix-audit-${cleanTime}.csv`;

    const escapeCsv = (val: string | number | undefined | null) => {
      if (val === undefined || val === null) return '""';
      const str = String(val);
      if (str.includes(',') || str.includes('"') || str.includes('\n')) {
        return `"${str.replace(/"/g, '""')}"`;
      }
      return `"${str}"`;
    };

    const lines: string[] = [];

    // Header & Audit Dossier Metadata
    lines.push('# =========================================================================');
    lines.push('# AEGISCORE XDR - TELEMETRY SURFACE HEALTH MATRIX AUDIT DOSSIER');
    lines.push('# =========================================================================');
    lines.push(`# Export Timestamp: ${timestamp}`);
    lines.push(`# Active Time Window: ${timeWindow}`);
    lines.push(`# Overall Surface Health Score: ${surfaceStats.healthScore} / 100`);
    lines.push(`# Total Telemetry Events Ingested: ${surfaceStats.total}`);
    lines.push(`# Critical Severity Events: ${surfaceStats.criticals}`);
    lines.push(`# High Severity Events: ${surfaceStats.highs}`);
    lines.push(`# Border Drops & Quarantines: ${surfaceStats.blocked} (${surfaceStats.blockRate}%)`);
    lines.push(`# User Configured Anomaly Warning Threshold: >= ${warningThreshold} sigma [Theme: ${warningTheme}]`);
    lines.push(`# User Configured Anomaly Critical Threshold: >= ${criticalThreshold} sigma [Theme: ${criticalTheme}]`);
    lines.push(`# Total Warning Anomaly Breaches: ${surfaceStats.warningAnomalies}`);
    lines.push(`# Total Critical Anomaly Breaches: ${surfaceStats.criticalAnomalies}`);
    lines.push('');

    // Section 1: Platform Surface Summary
    lines.push('--- SECTION 1: PLATFORM SURFACE HEALTH SUMMARY ---');
    lines.push([
      'Platform_Key',
      'Platform_Label',
      'OS_Family',
      'Enforcement_Engine',
      'Purdue_Level',
      'Critical_Events',
      'High_Events',
      'Medium_Events',
      'Low_Events',
      'Info_Events',
      'Total_Platform_Events',
      'Max_Anomaly_Delta_Sigma',
      'Avg_Anomaly_Delta_Sigma',
      'Warning_Anomaly_Count',
      'Critical_Anomaly_Count',
      'Evaluated_Health_Status'
    ].map(escapeCsv).join(','));

    PLATFORMS.forEach(plat => {
      let platTotal = 0;
      let allPlatEvents: TelemetryEvent[] = [];
      const sevCounts: Record<EventSeverity, number> = {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
      };

      SEVERITIES.forEach(sev => {
        const evts = matrixData[`${plat.key}_${sev.key}`] || [];
        sevCounts[sev.key] = evts.length;
        platTotal += evts.length;
        allPlatEvents = allPlatEvents.concat(evts);
      });

      const platHealth = evaluateCellHealth(allPlatEvents);

      lines.push([
        plat.key,
        plat.label,
        plat.osFamily,
        plat.engine,
        plat.purdueLevel,
        sevCounts.critical,
        sevCounts.high,
        sevCounts.medium,
        sevCounts.low,
        sevCounts.info,
        platTotal,
        platHealth.maxDelta,
        platHealth.avgDelta,
        platHealth.warningCount,
        platHealth.criticalCount,
        platHealth.status.toUpperCase()
      ].map(escapeCsv).join(','));
    });

    lines.push('');

    // Section 2: Platform x Severity Matrix Intersection Detail
    lines.push('--- SECTION 2: PLATFORM X SEVERITY MATRIX GRID INTERSECTIONS ---');
    lines.push([
      'Platform_Key',
      'Platform_Label',
      'Purdue_Level',
      'Severity',
      'Event_Count',
      'Percentage_Of_Platform_Events',
      'Max_Anomaly_Delta_Sigma',
      'Avg_Anomaly_Delta_Sigma',
      'Warning_Anomaly_Count',
      'Critical_Anomaly_Count',
      'Cell_Health_Status'
    ].map(escapeCsv).join(','));

    PLATFORMS.forEach(plat => {
      let platTotal = 0;
      SEVERITIES.forEach(sev => {
        platTotal += (matrixData[`${plat.key}_${sev.key}`] || []).length;
      });

      SEVERITIES.forEach(sev => {
        const cellEvents = matrixData[`${plat.key}_${sev.key}`] || [];
        const health = evaluateCellHealth(cellEvents);
        const count = cellEvents.length;
        const pct = Math.round((count / (platTotal || 1)) * 100);

        lines.push([
          plat.key,
          plat.label,
          plat.purdueLevel,
          sev.key.toUpperCase(),
          count,
          `${pct}%`,
          health.maxDelta,
          health.avgDelta,
          health.warningCount,
          health.criticalCount,
          health.status.toUpperCase()
        ].map(escapeCsv).join(','));
      });
    });

    lines.push('');

    // Section 3: Raw Telemetry Stream Snapshot
    lines.push('--- SECTION 3: RAW TELEMETRY EVENT STREAM SNAPSHOT ---');
    lines.push([
      'Event_ID',
      'Timestamp',
      'Matrix_Platform',
      'Device',
      'Severity',
      'Protocol',
      'Action',
      'Source_IP',
      'Source_Port',
      'Destination_IP',
      'Destination_Port',
      'Anomaly_Delta_Sigma',
      'Anomaly_Health_Evaluation',
      'MITRE_Technique',
      'Log_Message'
    ].map(escapeCsv).join(','));

    normalizedEvents.forEach(evt => {
      const d = evt.anomalyDelta || 0;
      let evalStatus = 'NOMINAL';
      if (d >= criticalThreshold) evalStatus = 'CRITICAL_BREACH';
      else if (d >= warningThreshold) evalStatus = 'WARNING_BREACH';

      lines.push([
        evt.id,
        evt.timestamp,
        evt.matrixPlatform,
        evt.device,
        evt.severity.toUpperCase(),
        evt.proto,
        evt.action,
        evt.srcIp,
        evt.srcPort,
        evt.dstIp,
        evt.dstPort,
        d,
        evalStatus,
        evt.mitreTechnique || 'N/A',
        evt.message
      ].map(escapeCsv).join(','));
    });

    // Create and trigger download
    const csvContent = lines.join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.setAttribute('href', url);
    link.setAttribute('download', filename);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setCsvNotice(`Audit CSV exported (${normalizedEvents.length} events, ${PLATFORMS.length} platforms)`);
    setTimeout(() => setCsvNotice(null), 3500);
  };

  // Get cell events for the focused side-panel
  const activeCellEvents = useMemo(() => {
    if (!selectedCell) return [];
    const key = `${selectedCell.platform}_${selectedCell.severity}`;
    const evts = matrixData[key] || [];

    let filtered = evts;
    if (actionFilter !== 'ALL') {
      filtered = filtered.filter(e => e.action === actionFilter);
    }

    if (!searchFilter.trim()) return filtered;
    const q = searchFilter.toLowerCase();
    return filtered.filter(e => 
      e.message.toLowerCase().includes(q) ||
      e.srcIp.toLowerCase().includes(q) ||
      e.device.toLowerCase().includes(q) ||
      e.proto.toLowerCase().includes(q) ||
      (e.mitreTechnique && e.mitreTechnique.toLowerCase().includes(q))
    );
  }, [selectedCell, matrixData, searchFilter, actionFilter]);

  // Selected cell platform metadata
  const selectedPlatformMeta = useMemo(() => {
    if (!selectedCell) return null;
    return PLATFORMS.find(p => p.key === selectedCell.platform) || null;
  }, [selectedCell]);

  // Selected cell health stats
  const selectedCellHealth = useMemo(() => {
    if (!selectedCell) return null;
    const key = `${selectedCell.platform}_${selectedCell.severity}`;
    const evts = matrixData[key] || [];
    return evaluateCellHealth(evts);
  }, [selectedCell, matrixData, warningThreshold, criticalThreshold]);

  // Copy raw telemetry log JSON to clipboard
  const handleCopyRawLog = (evt: TelemetryEvent) => {
    const rawJson = JSON.stringify({
      id: evt.id,
      timestamp: evt.timestamp,
      device: evt.device,
      platform: evt.platform,
      severity: evt.severity,
      action: evt.action,
      protocol: evt.proto,
      srcIp: evt.srcIp,
      srcPort: evt.srcPort,
      dstIp: evt.dstIp,
      dstPort: evt.dstPort,
      anomalyDelta: evt.anomalyDelta,
      thresholdAssessment: (evt.anomalyDelta || 0) >= criticalThreshold 
        ? `CRITICAL_ANOMALY (>= ${criticalThreshold}sigma)` 
        : (evt.anomalyDelta || 0) >= warningThreshold 
        ? `WARNING_ANOMALY (>= ${warningThreshold}sigma)` 
        : 'NOMINAL',
      mitreTechnique: evt.mitreTechnique,
      message: evt.message
    }, null, 2);

    navigator.clipboard.writeText(rawJson);
    setCopiedLogId(evt.id);
    setTimeout(() => setCopiedLogId(null), 2000);
  };

  // Download cell-specific logs as JSON
  const handleDownloadCellJson = () => {
    if (!selectedCell || activeCellEvents.length === 0) return;
    const filename = `telemetry-cell-${selectedCell.platform}-${selectedCell.severity}-${Date.now()}.json`;
    const payload = {
      matrixIntersection: {
        platform: selectedCell.platform,
        severity: selectedCell.severity,
        platformDetails: selectedPlatformMeta,
        healthEvaluation: selectedCellHealth,
        eventCount: activeCellEvents.length,
        exportedAt: new Date().toISOString(),
      },
      events: activeCellEvents,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const peakSpikeCell = anomalyOverlayStats.highestCell;

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden flex flex-col font-sans relative">
      {/* Toast Notification for CSV Export */}
      {csvNotice && (
        <div className="absolute top-3 right-3 z-50 bg-emerald-950 border border-emerald-600 text-emerald-200 px-3.5 py-2 rounded-lg shadow-lg flex items-center gap-2 text-xs font-mono animate-in fade-in slide-in-from-top-2">
          <Check className="w-4 h-4 text-emerald-400" />
          <span>{csvNotice}</span>
        </div>
      )}

      {/* Header Bar */}
      <div className="p-4 sm:p-5 border-b border-slate-800 bg-slate-950/80 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-cyan-950/80 border border-cyan-800 text-cyan-400">
              <Layers className="w-5 h-5 animate-pulse" />
            </span>
            <div>
              <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2 flex-wrap">
                <span>Telemetry Surface Health Matrix</span>
                <span className={`text-[11px] font-mono font-semibold px-2 py-0.5 rounded border uppercase ${
                  surfaceStats.healthScore > 80 
                    ? 'bg-emerald-950 text-emerald-300 border-emerald-800' 
                    : surfaceStats.healthScore > 50
                    ? 'bg-amber-950 text-amber-300 border-amber-800'
                    : 'bg-red-950 text-red-300 border-red-800'
                }`}>
                  Health: {surfaceStats.healthScore} / 100
                </span>
                <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-cyan-400 font-semibold">
                  Custom &Delta; Thresholds: &ge;{warningThreshold}&sigma; / &ge;{criticalThreshold}&sigma;
                </span>
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Cross-enclave correlation grid mapping real-time kernel packets & EDR traces. Click any cell to open focused Event Detail side-panel.
              </p>
            </div>
          </div>
        </div>

        {/* Action Controls & Audit Buttons */}
        <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
          {/* Interactive Anomaly Pulse Overlay Toggle Button */}
          <button
            type="button"
            onClick={() => setIsOverlayActive(!isOverlayActive)}
            className={`px-3 py-1.5 rounded-lg border font-bold transition-all flex items-center gap-1.5 cursor-pointer ${
              isOverlayActive
                ? 'bg-cyan-950 text-cyan-200 border-cyan-500 shadow-[0_0_12px_rgba(6,182,212,0.35)]'
                : 'bg-slate-950 hover:bg-slate-800 text-slate-400 border-slate-800'
            }`}
            title="Toggle interactive pulse animation overlay for cells exceeding custom anomaly thresholds"
          >
            <Radar className={`w-3.5 h-3.5 ${isOverlayActive ? 'text-cyan-400 animate-spin' : 'text-slate-500'}`} style={{ animationDuration: '6s' }} />
            <span>Anomaly Pulse Overlay</span>
            <span className={`text-[10px] px-1.5 py-0.2 rounded font-bold uppercase border ${
              isOverlayActive 
                ? 'bg-cyan-900/80 text-cyan-200 border-cyan-600' 
                : 'bg-slate-900 text-slate-500 border-slate-800'
            }`}>
              {isOverlayActive ? 'Active' : 'Muted'}
            </span>
          </button>

          {/* High-Performance CSS Spike Particles Toggle & Live Spike Trigger */}
          <button
            type="button"
            onClick={() => setIsSpikeParticlesEnabled((v) => !v)}
            className={`px-3 py-1.5 rounded-lg border font-bold transition-all flex items-center gap-1.5 cursor-pointer ${
              isSpikeParticlesEnabled
                ? 'bg-slate-950 text-rose-200 border-rose-700/80'
                : 'bg-slate-950 hover:bg-slate-800 text-slate-400 border-slate-800'
            }`}
            title="Toggle compositor-accelerated CSS particle animations for live packet inspection spikes"
          >
            <Zap className={`w-3.5 h-3.5 ${isSpikeParticlesEnabled ? 'text-rose-400' : 'text-slate-500'}`} />
            <span>CSS Spike Particles: {isSpikeParticlesEnabled ? 'On' : 'Off'}</span>
          </button>

          <button
            type="button"
            onClick={handleTriggerInspectionSpike}
            className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-900 text-amber-300 border border-amber-800/80 font-bold transition-all flex items-center gap-1.5 cursor-pointer"
            title="Simulate a multi-platform packet inspection spike burst to preview GPU-composited CSS particles"
          >
            <Flame className="w-3.5 h-3.5 text-amber-400" />
            <span>Simulate Spike</span>
          </button>

          {/* Download CSV Audit Button */}
          <button
            type="button"
            onClick={handleDownloadCsv}
            className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-900 text-cyan-300 border border-cyan-800/80 font-bold transition-all flex items-center gap-1.5 shadow-sm hover:border-cyan-600 cursor-pointer"
            title="Download CSV report of current grid state, platform metrics, and full audit logs"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Download CSV</span>
          </button>

          {/* Toggle Anomaly Thresholds Settings Panel */}
          <button
            type="button"
            onClick={() => setIsConfigOpen(!isConfigOpen)}
            className={`px-3 py-1.5 rounded-lg border font-bold transition-all flex items-center gap-1.5 cursor-pointer ${
              isConfigOpen
                ? 'bg-amber-950 text-amber-200 border-amber-500 shadow-[0_0_12px_rgba(245,158,11,0.35)]'
                : 'bg-slate-950 hover:bg-slate-800 text-slate-200 border-slate-700'
            }`}
            title="Open Settings Panel to define custom Warning & Critical anomalyDelta threshold values and color themes"
          >
            <SlidersHorizontal className="w-3.5 h-3.5 text-amber-400" />
            <span>Threshold Settings Panel</span>
            <span className="text-[10px] px-1.5 py-0.2 rounded bg-slate-900 text-amber-300 border border-amber-800">
              Warn: &ge;{warningThreshold.toFixed(1)}&sigma; · Crit: &ge;{criticalThreshold.toFixed(1)}&sigma;
            </span>
          </button>

          {/* Surface KPI Counters */}
          <div className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-slate-400">Total: </span>
            <strong className="text-slate-100 tabular-nums">{surfaceStats.total.toLocaleString()}</strong>
          </div>
          <div className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-red-900/80">
            <span className="text-red-400 font-medium">Criticals: </span>
            <strong className="text-red-300 tabular-nums">{surfaceStats.criticals}</strong>
          </div>
          <div className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-slate-400">Drops: </span>
            <strong className="text-emerald-400 tabular-nums">{surfaceStats.blocked} ({surfaceStats.blockRate}%)</strong>
          </div>
        </div>
      </div>

      {/* Interactive Anomaly Overlay Status Banner (When Overlay Active) */}
      {isOverlayActive && (
        <div className="px-4 py-2 bg-gradient-to-r from-cyan-950/70 via-slate-950/80 to-purple-950/60 border-b border-cyan-800/40 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
          <div className="flex items-center gap-2">
            <span className="relative flex h-2.5 w-2.5">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-cyan-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-cyan-500"></span>
            </span>
            <span className="text-slate-200 font-semibold">
              Interactive Pulse Overlay Active:
            </span>
            <span className="text-slate-400">
              Highlighting <span className="text-red-300 font-bold">{anomalyOverlayStats.criticalCells} critical</span> (&ge;{criticalThreshold}&sigma;) and <span className="text-amber-300 font-bold">{anomalyOverlayStats.warningCells} warning</span> (&ge;{warningThreshold}&sigma;) anomaly cells.
            </span>
          </div>

          <div className="flex items-center gap-2">
            {peakSpikeCell && (
              <button
                type="button"
                onClick={() => setSelectedCell({ 
                  platform: peakSpikeCell.platform, 
                  severity: peakSpikeCell.severity 
                })}
                className="px-2.5 py-0.5 rounded text-[11px] bg-red-950/90 hover:bg-red-900 text-red-200 border border-red-700/80 flex items-center gap-1 transition-colors cursor-pointer"
                title="Inspect the cell with highest statistical anomaly deviation"
              >
                <Crosshair className="w-3 h-3 text-red-400" />
                <span>Peak Spike: {peakSpikeCell.platform} ({anomalyOverlayStats.highestDelta}&sigma;)</span>
              </button>
            )}

            <button
              type="button"
              onClick={() => setOverlayMode(overlayMode === 'all' ? 'critical_only' : 'all')}
              className="px-2 py-0.5 rounded text-[11px] bg-slate-900 hover:bg-slate-800 text-cyan-300 border border-cyan-800/80 transition-colors"
            >
              Mode: {overlayMode === 'all' ? 'All Anomalies' : 'Critical Only'}
            </button>
          </div>
        </div>
      )}

      {/* Customizable Anomaly Delta Threshold Configurator Drawer */}
      {isConfigOpen && (
        <div className="p-4 sm:p-5 bg-slate-950 border-b border-amber-500/30 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <span className="p-1 rounded bg-amber-950 border border-amber-800 text-amber-400">
                <Sliders className="w-4 h-4" />
              </span>
              <div>
                <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <span>Custom Anomaly Delta (&Delta;&sigma;) Thresholds & Visual Palette</span>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-800">
                    Live Reactive Matrix
                  </span>
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Tune statistical deviation sensitivity (&sigma;) and color-coding to control what triggers 'Warning' and 'Critical' health states in the matrix grid.
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleResetThresholds}
                className="px-2.5 py-1 text-xs font-mono rounded bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 flex items-center gap-1 transition-colors cursor-pointer"
                title="Reset to default thresholds (2.0σ / 3.0σ)"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Reset Defaults</span>
              </button>
              <button
                type="button"
                onClick={() => setIsConfigOpen(false)}
                className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-slate-200 border border-slate-800 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Quick Presets Bar */}
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <span className="text-slate-400 flex items-center gap-1">
              <Sparkles className="w-3 h-3 text-cyan-400" />
              <span>Sensitivity Presets:</span>
            </span>
            <button
              type="button"
              onClick={() => handleApplyPreset('strict')}
              className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-850 text-cyan-300 border border-cyan-800/80 transition-colors cursor-pointer"
            >
              Strict SOC (&ge;1.5&sigma; / &ge;2.5&sigma;)
            </button>
            <button
              type="button"
              onClick={() => handleApplyPreset('standard')}
              className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-850 text-emerald-300 border border-emerald-800/80 transition-colors cursor-pointer"
            >
              Industry Standard (&ge;2.0&sigma; / &ge;3.0&sigma;)
            </button>
            <button
              type="button"
              onClick={() => handleApplyPreset('high_tolerance')}
              className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-850 text-purple-300 border border-purple-800/80 transition-colors cursor-pointer"
            >
              High-Tolerance OT/ICS (&ge;3.0&sigma; / &ge;4.5&sigma;)
            </button>
          </div>

          {/* Dual Sliders and Color Customization */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1">
            {/* Warning Threshold Card */}
            <div className={`p-4 rounded-xl border bg-slate-900/90 space-y-3 ${getThemeClasses.warn.border}`}>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-amber-400 animate-pulse" />
                  <span className="text-xs font-bold uppercase tracking-wider text-slate-200">
                    Warning Health Threshold (&ge;&Delta;&sigma;)
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="text-[10px] font-mono text-slate-400">
                    {anomalyOverlayStats.warningCells} cells active
                  </span>
                  <span className={`text-xs font-mono font-bold px-2 py-0.5 rounded border ${getThemeClasses.warn.badge}`}>
                    &ge; {warningThreshold.toFixed(1)} &sigma;
                  </span>
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs text-slate-400 font-mono">
                  <span>1.0 &sigma;</span>
                  <span className="text-amber-300 font-bold">{warningThreshold.toFixed(1)} &sigma; (Current)</span>
                  <span>3.5 &sigma;</span>
                </div>
                <div className="flex items-center gap-3">
                  <input
                    type="range"
                    min="1.0"
                    max="3.5"
                    step="0.1"
                    value={warningThreshold}
                    onChange={(e) => {
                      const val = parseFloat(e.target.value);
                      setWarningThreshold(val);
                      if (val >= criticalThreshold) {
                        setCriticalThreshold(parseFloat((val + 0.5).toFixed(1)));
                      }
                    }}
                    className="flex-1 accent-amber-400 cursor-pointer"
                  />
                  <div className="flex items-center gap-1 shrink-0">
                    <input
                      type="number"
                      min="0.5"
                      max="4.0"
                      step="0.1"
                      value={warningThreshold}
                      onChange={(e) => {
                        const val = parseFloat(e.target.value) || 1.0;
                        setWarningThreshold(val);
                        if (val >= criticalThreshold) {
                          setCriticalThreshold(parseFloat((val + 0.5).toFixed(1)));
                        }
                      }}
                      className="w-16 bg-slate-950 border border-slate-750 rounded px-2 py-0.5 text-xs text-amber-300 font-mono text-center focus:outline-none focus:border-amber-400"
                    />
                    <span className="text-xs text-slate-500 font-mono">&sigma;</span>
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between pt-2 border-t border-slate-800 text-xs">
                <span className="text-slate-400">Warning Color Theme:</span>
                <div className="flex items-center gap-1.5">
                  {(['amber', 'yellow', 'orange'] as WarningColorTheme[]).map((theme) => (
                    <button
                      key={theme}
                      type="button"
                      onClick={() => setWarningTheme(theme)}
                      className={`px-2 py-0.5 rounded text-[11px] font-mono capitalize transition-all border cursor-pointer ${
                        warningTheme === theme
                          ? 'border-amber-400 bg-amber-950 text-amber-200 font-bold shadow-sm'
                          : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {theme}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Critical Threshold Card */}
            <div className={`p-4 rounded-xl border bg-slate-900/90 space-y-3 ${getThemeClasses.crit.border}`}>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className={`w-2.5 h-2.5 rounded-full ${getThemeClasses.crit.ping} animate-ping`} />
                  <span className="text-xs font-bold uppercase tracking-wider text-slate-200">
                    Critical Health Threshold (&ge;&Delta;&sigma;)
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="text-[10px] font-mono text-red-400 font-semibold">
                    {anomalyOverlayStats.criticalCells} cells pulsing
                  </span>
                  <span className={`text-xs font-mono font-bold px-2 py-0.5 rounded border ${getThemeClasses.crit.badge}`}>
                    &ge; {criticalThreshold.toFixed(1)} &sigma;
                  </span>
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs text-slate-400 font-mono">
                  <span>2.0 &sigma;</span>
                  <span className="text-red-300 font-bold">{criticalThreshold.toFixed(1)} &sigma; (Current)</span>
                  <span>6.0 &sigma;</span>
                </div>
                <div className="flex items-center gap-3">
                  <input
                    type="range"
                    min="2.0"
                    max="6.0"
                    step="0.1"
                    value={criticalThreshold}
                    onChange={(e) => {
                      const val = parseFloat(e.target.value);
                      setCriticalThreshold(val);
                      if (val <= warningThreshold) {
                        setWarningThreshold(parseFloat((val - 0.5).toFixed(1)));
                      }
                    }}
                    className="flex-1 accent-red-500 cursor-pointer"
                  />
                  <div className="flex items-center gap-1 shrink-0">
                    <input
                      type="number"
                      min="1.5"
                      max="8.0"
                      step="0.1"
                      value={criticalThreshold}
                      onChange={(e) => {
                        const val = parseFloat(e.target.value) || 2.0;
                        setCriticalThreshold(val);
                        if (val <= warningThreshold) {
                          setWarningThreshold(parseFloat((val - 0.5).toFixed(1)));
                        }
                      }}
                      className="w-16 bg-slate-950 border border-slate-750 rounded px-2 py-0.5 text-xs text-red-300 font-mono text-center focus:outline-none focus:border-red-400"
                    />
                    <span className="text-xs text-slate-500 font-mono">&sigma;</span>
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between pt-2 border-t border-slate-800 text-xs">
                <span className="text-slate-400">Critical Color Theme:</span>
                <div className="flex items-center gap-1.5">
                  {(['red', 'rose', 'crimson', 'purple'] as CriticalColorTheme[]).map((theme) => (
                    <button
                      key={theme}
                      type="button"
                      onClick={() => setCriticalTheme(theme)}
                      className={`px-2 py-0.5 rounded text-[11px] font-mono capitalize transition-all border cursor-pointer ${
                        criticalTheme === theme
                          ? 'border-red-400 bg-red-950 text-red-200 font-bold shadow-sm'
                          : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {theme}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* The Color-Coded Heatmap Matrix Table */}
      <div className="p-4 overflow-x-auto">
        <table className="w-full text-left border-collapse select-none">
          <thead>
            <tr className="border-b border-slate-800 text-xs font-mono">
              <th className="p-3 text-slate-400 font-semibold w-64">
                Origin Platform & Enforcement Layer
              </th>
              {SEVERITIES.map(sev => (
                <th key={sev.key} className={`p-3 text-center font-bold ${sev.headerColor}`}>
                  <div className="flex items-center justify-center gap-1.5">
                    <span>{sev.label}</span>
                  </div>
                </th>
              ))}
              <th className="p-3 text-right text-slate-400 font-semibold w-28">
                Platform Load
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-850">
            {PLATFORMS.map(plat => {
              // Calculate platform row total
              let platTotal = 0;
              SEVERITIES.forEach(s => {
                platTotal += (matrixData[`${plat.key}_${s.key}`] || []).length;
              });

              return (
                <tr key={plat.key} className="hover:bg-slate-850/40 transition-colors">
                  {/* Platform Column Label */}
                  <td className="p-3">
                    <div className="flex items-center gap-2.5">
                      <div className="w-8 h-8 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-center text-cyan-400 shrink-0 font-mono text-xs font-bold">
                        {plat.key === 'OpenBSD' && 'PF'}
                        {plat.key === 'FreeBSD' && 'BSD'}
                        {plat.key === 'Linux' && 'eBPF'}
                        {plat.key === 'PaloAlto' && 'PAN'}
                        {plat.key === 'Fortinet' && 'FG'}
                        {plat.key === 'Cisco' && 'FTD'}
                        {plat.key === 'OT_ICS' && 'ICS'}
                        {plat.key === 'EDR' && 'EDR'}
                      </div>
                      <div>
                        <div className="text-xs font-bold text-slate-200 flex items-center gap-1.5">
                          <span>{plat.label}</span>
                          <span className="text-[10px] font-mono text-slate-500 font-normal">
                            ({plat.purdueLevel})
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-400 font-mono truncate max-w-[190px]" title={plat.engine}>
                          {plat.engine}
                        </div>
                      </div>
                    </div>
                  </td>

                  {/* Severity Cells with High-Performance CSS Packet Inspection Spike Particles */}
                  {SEVERITIES.map(sev => {
                    const cellKey = `${plat.key}_${sev.key}`;
                    const cellEvents = matrixData[cellKey] || [];
                    const count = cellEvents.length;
                    const health = evaluateCellHealth(cellEvents);
                    const isSelected = selectedCell?.platform === plat.key && selectedCell?.severity === sev.key;
                    const pulseClasses = getCellOverlayPulseClasses(health);
                    const simulatedSpike = liveSpikeCells[cellKey];
                    const effectiveSpikeTier: 'critical' | 'warning' | 'active' | 'none' =
                      health.status === 'critical' || simulatedSpike?.severity === 'critical'
                        ? 'critical'
                        : health.status === 'warning' || simulatedSpike?.severity === 'warning'
                          ? 'warning'
                          : count > 0
                            ? 'active'
                            : 'none';

                    const isBreach = effectiveSpikeTier === 'critical' || effectiveSpikeTier === 'warning';

                    return (
                      <td key={sev.key} className="p-2 text-center">
                        <button
                          type="button"
                          onClick={() => setSelectedCell({ platform: plat.key, severity: sev.key })}
                          className={`w-full py-2.5 px-3 rounded-lg border text-xs font-mono transition-all flex flex-col items-center justify-center gap-0.5 cursor-pointer relative overflow-hidden group ${
                            isSelected ? 'ring-2 ring-cyan-400 ring-offset-2 ring-offset-slate-950 scale-105 z-20 shadow-xl' : ''
                          } ${getCellHeatStyle(count, sev.key, health)} ${pulseClasses} ${
                            simulatedSpike?.severity === 'critical' ? 'border-red-500 bg-red-950/75 text-red-100' : ''
                          } ${
                            simulatedSpike?.severity === 'warning' ? 'border-amber-500 bg-amber-950/65 text-amber-100' : ''
                          }`}
                          title={`Click to inspect Event Detail side-panel (${count} events). Status: ${health.status.toUpperCase()} (Max Δ: ${health.maxDelta}σ)`}
                        >
                          {/* GPU-Composited CSS Particle Layer for Live Packet Inspection Spikes */}
                          {isSpikeParticlesEnabled && effectiveSpikeTier !== 'none' && (
                            <div className="tsm-particle-stage" aria-hidden="true">
                              {effectiveSpikeTier === 'critical' && (
                                <>
                                  <span className="tsm-spike-shockwave-ring" />
                                  <span
                                    className="tsm-dpi-sweep-beam tsm-dpi-sweep-critical"
                                    style={{ ['--tsm-sweep-dur' as string]: '1.45s' }}
                                  />
                                  {CRITICAL_PARTICLE_VECTORS.map((vec, idx) => (
                                    <span
                                      key={idx}
                                      className="tsm-spike-particle tsm-spike-particle-critical"
                                      style={{
                                        left: vec.left,
                                        ['--tsm-dx' as string]: vec.dx,
                                        ['--tsm-dy' as string]: vec.dy,
                                        ['--tsm-dur' as string]: vec.dur,
                                        ['--tsm-delay' as string]: vec.delay,
                                      }}
                                    />
                                  ))}
                                </>
                              )}

                              {effectiveSpikeTier === 'warning' && (
                                <>
                                  <span
                                    className="tsm-dpi-sweep-beam tsm-dpi-sweep-warning"
                                    style={{ ['--tsm-sweep-dur' as string]: '2.1s' }}
                                  />
                                  {WARNING_PARTICLE_VECTORS.map((vec, idx) => (
                                    <span
                                      key={idx}
                                      className="tsm-spike-particle tsm-spike-particle-warning"
                                      style={{
                                        left: vec.left,
                                        ['--tsm-dx' as string]: vec.dx,
                                        ['--tsm-dy' as string]: vec.dy,
                                        ['--tsm-dur' as string]: vec.dur,
                                        ['--tsm-delay' as string]: vec.delay,
                                      }}
                                    />
                                  ))}
                                </>
                              )}

                              {effectiveSpikeTier === 'active' && (
                                <>
                                  <span
                                    className="tsm-packet-micro-stream"
                                    style={{
                                      top: '28%',
                                      ['--tsm-dur' as string]: '2.4s',
                                      ['--tsm-delay' as string]: '0s',
                                    }}
                                  />
                                  <span
                                    className="tsm-packet-micro-stream"
                                    style={{
                                      top: '72%',
                                      ['--tsm-dur' as string]: '2.9s',
                                      ['--tsm-delay' as string]: '-1.25s',
                                    }}
                                  />
                                </>
                              )}
                            </div>
                          )}

                          {/* Subtle radar gradient overlay in pulse mode */}
                          {isOverlayActive && isBreach && (
                            <div 
                              className={`absolute inset-0 pointer-events-none opacity-30 ${
                                effectiveSpikeTier === 'critical'
                                  ? 'bg-gradient-to-tr from-red-600/40 via-transparent to-red-500/20' 
                                  : 'bg-gradient-to-tr from-amber-600/40 via-transparent to-amber-500/20'
                              }`} 
                            />
                          )}

                          <div className="flex items-center gap-1 font-bold text-sm tabular-nums relative z-10">
                            <span>{count}</span>
                          </div>
                          
                          {(count > 0 || simulatedSpike) && (
                            <div className="flex items-center gap-1 text-[10px] opacity-90 font-normal relative z-10 tabular-nums">
                              {simulatedSpike ? (
                                <span className={simulatedSpike.severity === 'critical' ? 'text-rose-200 font-semibold' : 'text-amber-200 font-semibold'}>
                                  {simulatedSpike.kpps}k pps
                                </span>
                              ) : (
                                <span>{Math.round((count / (platTotal || 1)) * 100)}%</span>
                              )}
                              {health.maxDelta > 0 && (
                                <span className={`font-mono font-semibold px-1 rounded ${
                                  health.status === 'critical' 
                                    ? 'bg-red-950/80 text-red-200 border border-red-800/80' 
                                    : health.status === 'warning' 
                                    ? 'bg-amber-950/80 text-amber-200 border border-amber-800/80' 
                                    : 'text-slate-400'
                                }`}>
                                  &Delta;{health.maxDelta}&sigma;
                                </span>
                              )}
                            </div>
                          )}
                        </button>
                      </td>
                    );
                  })}

                  {/* Row Total */}
                  <td className="p-3 text-right font-mono text-xs text-slate-300 font-bold tabular-nums">
                    {platTotal}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Threshold Status Legend Bar */}
      <div className="px-4 py-2.5 bg-slate-950/70 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
        <div className="flex flex-wrap items-center gap-4 text-slate-400">
          <span className="text-slate-300 font-semibold flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
            <span>Health Scale:</span>
          </span>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-400" />
            <span>Nominal (&lt;{warningThreshold}&sigma;)</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-amber-400" />
            <span className={getThemeClasses.warn.text}>
              Warning (&ge;{warningThreshold}&sigma; to &lt;{criticalThreshold}&sigma;)
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className={`w-2.5 h-2.5 rounded-full ${getThemeClasses.crit.ping} animate-pulse`} />
            <span className={getThemeClasses.crit.text}>
              Critical (&ge;{criticalThreshold}&sigma;)
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-slate-400">Active Breaches:</span>
          <span className="px-2 py-0.5 rounded bg-slate-900 border border-amber-800 text-amber-300 font-bold">
            {surfaceStats.warningAnomalies} Warning
          </span>
          <span className="px-2 py-0.5 rounded bg-slate-900 border border-red-800 text-red-300 font-bold">
            {surfaceStats.criticalAnomalies} Critical
          </span>
        </div>
      </div>

      {/* Footer Info Strip */}
      <div className="p-3 bg-slate-950 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
        <div className="flex items-center gap-2 text-cyan-400">
          <Activity className="w-3.5 h-3.5" />
          <span>MATRIX SAMPLING: Real-time kernel ring buffers & syslog demux</span>
        </div>
        <div className="flex items-center gap-3">
          <span>8 Origin Platforms</span>
          <span>·</span>
          <span>5 Severity Buckets</span>
          <span>·</span>
          <span className="text-emerald-400">0 dropped frames</span>
          <span>·</span>
          <span>Side-Panel Inspector: Ready</span>
        </div>
      </div>

      {/* FOCUSED 'EVENT DETAIL' SIDE-PANEL DRAWER */}
      {selectedCell && (
        <div className="fixed inset-0 z-50 overflow-hidden flex justify-end animate-in fade-in duration-200">
          {/* Backdrop Blur */}
          <div 
            className="fixed inset-0 bg-slate-950/75 backdrop-blur-sm transition-opacity"
            onClick={() => setSelectedCell(null)}
            title="Click to dismiss side-panel"
          />

          {/* Slide-over Side Panel */}
          <aside 
            className="relative z-10 w-full sm:w-[580px] md:w-[680px] bg-slate-900/98 backdrop-blur-2xl border-l border-slate-700 shadow-2xl flex flex-col h-full overflow-hidden animate-in slide-in-from-right duration-250 font-sans"
            role="dialog"
            aria-modal="true"
          >
            {/* Side-Panel Header */}
            <div className="p-4 sm:p-5 border-b border-slate-800 bg-slate-950/90 flex flex-col gap-3 shrink-0">
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <div className="w-9 h-9 rounded-lg bg-cyan-950 border border-cyan-800 flex items-center justify-center text-cyan-400 shrink-0 font-mono text-xs font-bold shadow-sm">
                    {selectedCell.platform === 'OpenBSD' && 'PF'}
                    {selectedCell.platform === 'FreeBSD' && 'BSD'}
                    {selectedCell.platform === 'Linux' && 'eBPF'}
                    {selectedCell.platform === 'PaloAlto' && 'PAN'}
                    {selectedCell.platform === 'Fortinet' && 'FG'}
                    {selectedCell.platform === 'Cisco' && 'FTD'}
                    {selectedCell.platform === 'OT_ICS' && 'ICS'}
                    {selectedCell.platform === 'EDR' && 'EDR'}
                  </div>
                  <div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <h3 className="text-base font-bold text-slate-100 flex items-center gap-2">
                        <span>Event Detail:</span>
                        <span className="font-mono text-cyan-300">{selectedPlatformMeta?.label}</span>
                        <span className="text-slate-500">×</span>
                        <span className={`px-2 py-0.5 rounded text-xs font-mono uppercase font-bold border ${
                          SEVERITIES.find(s => s.key === selectedCell.severity)?.badgeColor
                        }`}>
                          {selectedCell.severity}
                        </span>
                      </h3>
                    </div>
                    <p className="text-xs text-slate-400 font-mono mt-0.5">
                      {selectedPlatformMeta?.osFamily} · {selectedPlatformMeta?.engine} ({selectedPlatformMeta?.purdueLevel})
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={handleDownloadCellJson}
                    className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-cyan-300 hover:text-cyan-200 border border-slate-700 transition-colors cursor-pointer"
                    title="Export contributing telemetry events as JSON"
                  >
                    <Download className="w-4 h-4" />
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedCell(null)}
                    className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-slate-100 border border-slate-700 transition-colors cursor-pointer"
                    title="Close side-panel (Esc)"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              </div>

              {/* Cell Telemetry Metrics Row */}
              <div className="grid grid-cols-4 gap-2 text-xs font-mono pt-1">
                <div className="p-2 rounded-lg bg-slate-900 border border-slate-800">
                  <span className="text-[10px] text-slate-400 block uppercase">Contributing</span>
                  <span className="text-sm font-bold text-slate-100 tabular-nums">{activeCellEvents.length}</span>
                </div>
                <div className={`p-2 rounded-lg border ${
                  selectedCellHealth?.status === 'critical'
                    ? 'bg-red-950/50 border-red-800 text-red-300'
                    : selectedCellHealth?.status === 'warning'
                    ? 'bg-amber-950/50 border-amber-800 text-amber-300'
                    : 'bg-slate-900 border-slate-800 text-slate-200'
                }`}>
                  <span className="text-[10px] text-slate-400 block uppercase">Peak &Delta;&sigma; Anomaly</span>
                  <span className="text-sm font-bold tabular-nums">
                    {selectedCellHealth?.maxDelta}&sigma;
                  </span>
                </div>
                <div className="p-2 rounded-lg bg-slate-900 border border-slate-800">
                  <span className="text-[10px] text-slate-400 block uppercase">Avg Deviation</span>
                  <span className="text-sm font-bold text-slate-200 tabular-nums">
                    {selectedCellHealth?.avgDelta}&sigma;
                  </span>
                </div>
                <div className="p-2 rounded-lg bg-slate-900 border border-slate-800">
                  <span className="text-[10px] text-slate-400 block uppercase">Cell Status</span>
                  <span className={`text-xs font-bold uppercase ${
                    selectedCellHealth?.status === 'critical' ? 'text-red-400' : selectedCellHealth?.status === 'warning' ? 'text-amber-400' : 'text-emerald-400'
                  }`}>
                    {selectedCellHealth?.status}
                  </span>
                </div>
              </div>

              {/* Filter & View Mode Controls */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pt-1">
                <div className="relative flex-1">
                  <input
                    type="text"
                    placeholder="Search raw logs by IP, message, protocol, technique..."
                    value={searchFilter}
                    onChange={(e) => setSearchFilter(e.target.value)}
                    className="w-full text-xs bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-slate-200 placeholder:text-slate-500 font-mono focus:outline-none focus:border-cyan-500"
                  />
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
                  {searchFilter && (
                    <button
                      type="button"
                      onClick={() => setSearchFilter('')}
                      className="absolute right-2 top-2 text-slate-500 hover:text-slate-300"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>

                <div className="flex items-center gap-1.5 shrink-0 text-xs font-mono">
                  {/* Action Filter */}
                  <select
                    value={actionFilter}
                    onChange={(e) => setActionFilter(e.target.value as any)}
                    className="bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1 text-slate-300 text-xs font-mono focus:outline-none focus:border-cyan-500 cursor-pointer"
                  >
                    <option value="ALL">All Actions</option>
                    <option value="BLOCK">BLOCK Only</option>
                    <option value="PASS">PASS Only</option>
                    <option value="ALERT">ALERT Only</option>
                    <option value="QUARANTINE">QUARANTINE Only</option>
                  </select>

                  {/* Log View Tab */}
                  <div className="inline-flex rounded-lg p-0.5 bg-slate-950 border border-slate-800 text-[11px]">
                    <button
                      type="button"
                      onClick={() => setActiveLogTab('formatted')}
                      className={`px-2 py-0.5 rounded transition-colors ${activeLogTab === 'formatted' ? 'bg-slate-800 text-cyan-300 font-bold' : 'text-slate-400'}`}
                    >
                      Disassembly
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveLogTab('raw_json')}
                      className={`px-2 py-0.5 rounded transition-colors ${activeLogTab === 'raw_json' ? 'bg-slate-800 text-cyan-300 font-bold' : 'text-slate-400'}`}
                    >
                      Raw JSON
                    </button>
                  </div>
                </div>
              </div>
            </div>

            {/* Side-Panel Body: Raw Telemetry Stream */}
            <div className="flex-1 overflow-y-auto p-4 sm:p-5 space-y-3">
              {activeCellEvents.length === 0 ? (
                <div className="p-8 text-center rounded-xl border border-slate-800 bg-slate-950/60 text-slate-500 text-xs font-mono space-y-2">
                  <Terminal className="w-6 h-6 mx-auto text-slate-600" />
                  <p>No telemetry events matching the current search criteria.</p>
                  <p className="text-[11px] text-slate-600">Try clearing the search filter or switching action mode.</p>
                </div>
              ) : (
                activeCellEvents.map(evt => {
                  const delta = evt.anomalyDelta || 0;
                  const isCritAnomaly = delta >= criticalThreshold;
                  const isWarnAnomaly = !isCritAnomaly && delta >= warningThreshold;

                  return (
                    <div
                      key={evt.id}
                      className={`rounded-xl border transition-all text-xs font-mono p-3.5 space-y-2.5 ${
                        isCritAnomaly 
                          ? 'border-red-600/70 bg-red-950/25 shadow-[0_0_12px_rgba(239,68,68,0.2)]' 
                          : isWarnAnomaly 
                          ? 'border-amber-600/70 bg-amber-950/25' 
                          : 'border-slate-800 bg-slate-950/80 hover:border-slate-700'
                      }`}
                    >
                      {/* Top Header of Log Item */}
                      <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-850">
                        <div className="flex items-center gap-2">
                          <span className="text-slate-400">{evt.timestamp}</span>
                          <span className="font-bold text-slate-200">{evt.device}</span>
                          <span className={`px-1.5 py-0.2 rounded text-[10px] font-bold ${
                            evt.action === 'BLOCK' ? 'bg-red-950 text-red-300 border border-red-800' : evt.action === 'ALERT' ? 'bg-amber-950 text-amber-300 border border-amber-800' : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                          }`}>
                            {evt.action}
                          </span>
                          <span className="text-cyan-400 font-semibold">{evt.proto}</span>
                        </div>

                        <div className="flex items-center gap-1.5">
                          {delta > 0 && (
                            <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border flex items-center gap-1 ${
                              isCritAnomaly
                                ? getThemeClasses.crit.badge
                                : isWarnAnomaly
                                ? getThemeClasses.warn.badge
                                : 'bg-slate-900 text-slate-300 border-slate-800'
                            }`}>
                              <Flame className="w-3 h-3" />
                              <span>&Delta; {delta}&sigma; {isCritAnomaly ? '[CRIT]' : isWarnAnomaly ? '[WARN]' : ''}</span>
                            </span>
                          )}

                          <button
                            type="button"
                            onClick={() => handleCopyRawLog(evt)}
                            className="px-2 py-0.5 rounded text-[11px] bg-slate-900 hover:bg-slate-850 text-slate-300 border border-slate-800 flex items-center gap-1 transition-colors cursor-pointer"
                            title="Copy event payload to clipboard"
                          >
                            {copiedLogId === evt.id ? (
                              <>
                                <Check className="w-3 h-3 text-emerald-400" />
                                <span className="text-emerald-400 font-bold">Copied</span>
                              </>
                            ) : (
                              <>
                                <Copy className="w-3 h-3 text-slate-400" />
                                <span>Copy</span>
                              </>
                            )}
                          </button>
                        </div>
                      </div>

                      {/* Connection Flow & MITRE Technique */}
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                        <div className="flex items-center gap-1.5 text-slate-300">
                          <span className="text-slate-400">Flow:</span>
                          <span className="font-semibold text-cyan-300">{evt.srcIp}:{evt.srcPort}</span>
                          <span className="text-slate-500">&rarr;</span>
                          <span className="font-semibold text-slate-200">{evt.dstIp}:{evt.dstPort}</span>
                        </div>

                        {evt.mitreTechnique && (
                          <div className="flex items-center gap-1">
                            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-purple-950 text-purple-300 border border-purple-800">
                              MITRE {evt.mitreTechnique}
                            </span>
                          </div>
                        )}
                      </div>

                      {/* Message / Disassembled Log Content */}
                      {activeLogTab === 'formatted' ? (
                        <div className="bg-slate-900/90 rounded-lg p-2.5 border border-slate-850 space-y-1">
                          <div className="text-slate-300 text-xs font-sans leading-relaxed">
                            {evt.message}
                          </div>
                          <div className="text-[10px] text-slate-500 font-mono flex items-center justify-between pt-1 border-t border-slate-850">
                            <span>ID: {evt.id}</span>
                            <span>Engine: {selectedPlatformMeta?.engine}</span>
                          </div>
                        </div>
                      ) : (
                        <pre className="bg-slate-950 p-2.5 rounded-lg border border-slate-850 text-[10px] text-cyan-300 overflow-x-auto leading-relaxed select-all">
                          {JSON.stringify(evt, null, 2)}
                        </pre>
                      )}

                      {/* Actions Footer */}
                      <div className="flex items-center justify-between pt-1 text-[11px]">
                        <span className="text-slate-500">
                          {isCritAnomaly 
                            ? 'Flagged: Exceeds Critical Threshold' 
                            : isWarnAnomaly 
                            ? 'Flagged: Exceeds Warning Threshold' 
                            : 'Normal stateful packet flow'}
                        </span>

                        <div className="flex items-center gap-2">
                          {onQuarantineIp && evt.action !== 'BLOCK' && (
                            <button
                              type="button"
                              onClick={() => onQuarantineIp(evt.srcIp)}
                              className="px-2.5 py-1 text-[11px] font-mono font-semibold rounded bg-red-950 hover:bg-red-900 text-red-300 border border-red-800 transition-colors cursor-pointer"
                            >
                              Quarantine IP ({evt.srcIp})
                            </button>
                          )}
                          {onSelectEvent && (
                            <button
                              type="button"
                              onClick={() => onSelectEvent(evt)}
                              className="px-2 py-1 text-[11px] font-mono rounded bg-slate-900 hover:bg-slate-800 text-cyan-300 border border-slate-800 transition-colors cursor-pointer"
                            >
                              Trace Event
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            {/* Side-Panel Footer */}
            <div className="p-3 bg-slate-950 border-t border-slate-800 flex items-center justify-between text-xs font-mono text-slate-400 shrink-0">
              <div className="flex items-center gap-2 text-cyan-400">
                <Terminal className="w-3.5 h-3.5" />
                <span>Cell Inspection Buffer: {activeCellEvents.length} events loaded</span>
              </div>
              <button
                type="button"
                onClick={() => setSelectedCell(null)}
                className="px-3 py-1 rounded bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 transition-colors cursor-pointer"
              >
                Done
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Open-Source & Commercial Observability Telemetry Integrations (Grafana, Prometheus, Loki, OTel, Datadog, Dynatrace, etc.) */}
      <ObservabilityTelemetryIntegrationsHub telemetryEvents={telemetryEvents} />
    </div>
  );
};
