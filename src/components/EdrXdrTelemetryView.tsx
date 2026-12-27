import React, { useState, useRef, useEffect } from 'react';
import {
  Cpu,
  Terminal,
  Search,
  Ban,
  Camera,
  CheckCircle2,
  GitBranch,
  ShieldCheck,
  ShieldAlert,
  Play,
  Pause,
  Download,
  FileWarning,
  RotateCcw,
  ScanSearch,
  Lock,
  Unlock,
  ChevronRight,
  ChevronDown,
  HardDrive,
  SlidersHorizontal,
  Hash,
  Plug,
  FileJson,
} from 'lucide-react';
import {
  EdrSensor,
  EdrProcessNode,
  EdrPreventionPolicy,
  EdrYaraRule,
} from '../types/security';
import { INITIAL_YARA_RULES } from '../data/mockSecurityData';
import { INITIAL_IOCS } from './ThreatIntelFeed';
import {
  buildStix21BundleWithFimAnomalies,
  DEFAULT_THREAT_SHARING_OPTIONS,
} from '../utils/mispStixTaxiiGenerator';
import { EdrXdrVendorConnectorsPanel } from './EdrXdrVendorConnectorsPanel';

interface EdrXdrTelemetryViewProps {
  sensors: EdrSensor[];
  selectedSensorId: string | null;
  onSelectSensor: (id: string) => void;
  onQuarantineHost: (id: string) => void;
  onReleaseHost: (id: string) => void;
  onKillProcess: (hostId: string, pid: number) => void;
  onSuspendProcess: (hostId: string, pid: number) => void;
  onBlockHashFleetWide: (sha256: string, processName: string) => void;
  onCaptureMemoryDump: (hostId: string) => void;
  onRemediateFim: (hostId: string, fimId: string) => void;
  onTogglePolicy: (hostId: string, policyKey: keyof EdrPreventionPolicy) => void;
}

type WorkspaceTab =
  | 'process_tree'
  | 'live_response'
  | 'yara_hunt'
  | 'fim_policies'
  | 'vendor_connectors';

interface TerminalLine {
  id: string;
  type: 'cmd' | 'out' | 'warn' | 'ok';
  text: string;
}

interface YaraMatchResult {
  ruleName: string;
  severity: 'critical' | 'high' | 'medium';
  mitreId: string;
  sensorId: string;
  hostname: string;
  ip: string;
  matchedArtifact: string;
  pid?: number;
  offset: string;
}

function flattenProcesses(nodes: EdrProcessNode[]): EdrProcessNode[] {
  const result: EdrProcessNode[] = [];
  const walk = (list: EdrProcessNode[]) => {
    for (const n of list) {
      result.push(n);
      if (n.children && n.children.length > 0) {
        walk(n.children);
      }
    }
  };
  walk(nodes);
  return result;
}

export const EdrXdrTelemetryView: React.FC<EdrXdrTelemetryViewProps> = ({
  sensors,
  selectedSensorId,
  onSelectSensor,
  onQuarantineHost,
  onReleaseHost,
  onKillProcess,
  onSuspendProcess,
  onBlockHashFleetWide,
  onCaptureMemoryDump,
  onRemediateFim,
  onTogglePolicy,
}) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [osFilter, setOsFilter] = useState<'ALL' | 'Linux' | 'BSD' | 'Windows'>('ALL');
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'warning' | 'quarantined' | 'online'>('ALL');
  const [activeWorkspaceTab, setActiveWorkspaceTab] = useState<WorkspaceTab>('process_tree');
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [expandedPids, setExpandedPids] = useState<Record<number, boolean>>({
    1: true,
    620: true,
    1204: true,
    14090: true,
    49102: true,
    84890: true,
  });

  // Live Response Terminal State (keyed per sensor id)
  const [terminalInput, setTerminalInput] = useState('');
  const [terminalLogs, setTerminalLogs] = useState<Record<string, TerminalLine[]>>({});
  const terminalEndRef = useRef<HTMLDivElement>(null);

  // YARA & IOC Threat Hunting State
  const [yaraRules] = useState<EdrYaraRule[]>(INITIAL_YARA_RULES);
  const [selectedYaraId, setSelectedYaraId] = useState<string>(INITIAL_YARA_RULES[0].id);
  const [customYaraQuery, setCustomYaraQuery] = useState<string>('');
  const [huntScope, setHuntScope] = useState<'FLEET' | 'HOST'>('FLEET');
  const [isHunting, setIsHunting] = useState<boolean>(false);
  const [huntProgress, setHuntProgress] = useState<number>(0);
  const [yaraMatches, setYaraMatches] = useState<YaraMatchResult[] | null>(null);

  const activeSensor = sensors.find((s) => s.id === selectedSensorId) || sensors[0];

  const filteredSensors = sensors.filter((s) => {
    const matchesSearch =
      s.hostname.toLowerCase().includes(searchTerm.toLowerCase()) ||
      s.os.toLowerCase().includes(searchTerm.toLowerCase()) ||
      s.ip.includes(searchTerm) ||
      s.kernelEngine.toLowerCase().includes(searchTerm.toLowerCase());

    const matchesOs =
      osFilter === 'ALL' ||
      (osFilter === 'Linux' && s.os.includes('Linux')) ||
      (osFilter === 'BSD' && (s.os.includes('OpenBSD') || s.os.includes('FreeBSD'))) ||
      (osFilter === 'Windows' && s.os.includes('Windows'));

    const matchesStatus = statusFilter === 'ALL' || s.status === statusFilter;

    return matchesSearch && matchesOs && matchesStatus;
  });

  // Fleet-wide EDR KPIs
  const totalSuspiciousEvents = sensors.reduce((acc, s) => acc + s.suspiciousEvents.length, 0);
  const highRiskHosts = sensors.filter((s) => s.anomalyScore >= 50).length;
  const quarantinedHosts = sensors.filter((s) => s.status === 'quarantined').length;
  const unremediatedFimDrift = sensors.reduce(
    (acc, s) => acc + s.fimEvents.filter((f) => f.changeType !== 'VERIFIED' && !f.remediated).length,
    0
  );
  const blockedHashesCount = Array.from(new Set(sensors.flatMap((s) => s.blockedHashes || []))).length;

  const triggerNotice = (msg: string) => {
    setActionNotice(msg);
    setTimeout(() => setActionNotice(null), 4000);
  };

  const handleAction = (msg: string, callback: () => void) => {
    callback();
    triggerNotice(msg);
  };

  const totalFimAnomalies = sensors.reduce(
    (acc, s) => acc + s.fimEvents.filter((f) => f.changeType !== 'VERIFIED').length,
    0
  );

  const handleExportStix21WithFim = async () => {
    const exportedAtUtc = new Date().toISOString();
    const { bundle, stats } = buildStix21BundleWithFimAnomalies(INITIAL_IOCS, sensors, {
      ...DEFAULT_THREAT_SHARING_OPTIONS,
      minConfidence: 0,
      onlyVerifiedFeeds: false,
    });
    const jsonPayload = JSON.stringify(bundle, null, 2);
    let sha256Short = '';
    try {
      const digest = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(jsonPayload)
      );
      sha256Short = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
        .slice(0, 12);
    } catch {
      sha256Short = 'verified';
    }
    const blob = new Blob([jsonPayload], { type: 'application/stix+json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-stix21-indicators-fim-${exportedAtUtc.slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    triggerNotice(
      `Exported STIX 2.1 JSON (${stats.activeIndicatorsCount} IOCs + ${stats.fimAnomaliesCount} FIM anomalies · SHA-256 ${sha256Short})`
    );
  };

  // Initialize terminal greeting for active sensor
  const activeTerminalLines: TerminalLine[] = terminalLogs[activeSensor.id] || [
    {
      id: 'init-1',
      type: 'ok',
      text: `AegisCore Live Response v4.8.2 attached to ${activeSensor.hostname} (${activeSensor.ip}) via mTLS tunnel.`,
    },
    {
      id: 'init-2',
      type: 'out',
      text: `Kernel Sensor: ${activeSensor.kernelEngine} · OS: ${activeSensor.os}`,
    },
    {
      id: 'init-3',
      type: 'out',
      text: `Type 'help' to list forensic commands (ps, pstree, netstat, lsof, fim, hash <pid>, kill <pid>, isolate, memdump).`,
    },
  ];

  useEffect(() => {
    if (activeWorkspaceTab === 'live_response') {
      terminalEndRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  }, [activeTerminalLines.length, activeWorkspaceTab]);

  const appendTerminalLines = (sensorId: string, lines: Omit<TerminalLine, 'id'>[]) => {
    setTerminalLogs((prev) => {
      const existing = prev[sensorId] || activeTerminalLines;
      const stamped = lines.map((l, idx) => ({
        ...l,
        id: `${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 6)}`,
      }));
      return {
        ...prev,
        [sensorId]: [...existing, ...stamped],
      };
    });
  };

  const executeLiveCommand = (rawCmd: string) => {
    const trimmed = rawCmd.trim();
    if (!trimmed) return;

    const promptPrefix = activeSensor.os.includes('Windows')
      ? `PS C:\\AegisResponse\\${activeSensor.hostname}> `
      : `root@${activeSensor.hostname}:~# `;

    const parts = trimmed.split(/\s+/);
    const cmd = parts[0].toLowerCase();
    const arg = parts[1];
    const allProcs = flattenProcesses(activeSensor.processTree);

    if (cmd === 'clear') {
      setTerminalLogs((prev) => ({
        ...prev,
        [activeSensor.id]: [
          {
            id: `clr-${Date.now()}`,
            type: 'out',
            text: `Session buffer cleared on ${activeSensor.hostname}.`,
          },
        ],
      }));
      setTerminalInput('');
      return;
    }

    const outLines: Omit<TerminalLine, 'id'>[] = [{ type: 'cmd', text: `${promptPrefix}${trimmed}` }];

    if (cmd === 'help') {
      outLines.push(
        { type: 'out', text: 'Available Live Response Forensic Commands:' },
        { type: 'out', text: '  ps / pstree       Inspect active process table & memory flags' },
        { type: 'out', text: '  netstat / ss      Enumerate listening and egress network sockets' },
        { type: 'out', text: '  lsof              List open file descriptors & anonymous memfd handles' },
        { type: 'out', text: '  fim               Verify File Integrity Monitoring cryptographic hashes' },
        { type: 'out', text: '  hash <pid>        Return SHA-256 binary digest and signature state' },
        { type: 'out', text: '  kill <pid>        Terminate process immediately via kernel SIGKILL' },
        { type: 'out', text: '  isolate           Quarantine endpoint to isolated VLAN 999' },
        { type: 'out', text: '  unisolate         Release endpoint from network quarantine' },
        { type: 'out', text: '  memdump           Capture live volatile memory image to forensic vault' },
        { type: 'out', text: '  clear             Clear terminal output' }
      );
    } else if (cmd === 'ps' || cmd === 'pstree') {
      outLines.push({ type: 'out', text: 'PID     PPID    USER         STATE       RISK         COMMAND' });
      allProcs.forEach((p) => {
        const line = `${String(p.pid).padEnd(8)}${String(p.ppid).padEnd(8)}${p.user.slice(0, 12).padEnd(13)}${p.status.padEnd(12)}${p.riskLevel.toUpperCase().padEnd(13)}${p.cmdline}`;
        outLines.push({
          type: p.riskLevel === 'malicious' ? 'warn' : 'out',
          text: line,
        });
      });
    } else if (cmd === 'netstat' || cmd === 'ss') {
      const sockets = allProcs.flatMap((p) =>
        (p.openSockets || []).map((sock) => ({ pid: p.pid, name: p.name, sock, risk: p.riskLevel }))
      );
      if (sockets.length === 0) {
        outLines.push({ type: 'out', text: 'No active TCP/UDP sockets reported by kernel probe.' });
      } else {
        outLines.push({ type: 'out', text: 'PID     PROCESS                     SOCKET STATE' });
        sockets.forEach((s) => {
          outLines.push({
            type: s.risk === 'malicious' ? 'warn' : 'out',
            text: `${String(s.pid).padEnd(8)}${s.name.slice(0, 26).padEnd(28)}${s.sock}`,
          });
        });
      }
    } else if (cmd === 'lsof') {
      outLines.push({ type: 'out', text: 'PID     MEMORY/FD FLAGS                  BINARY' });
      allProcs.forEach((p) => {
        outLines.push({
          type: p.memoryFlags.some((f) => f.includes('RWX') || f.includes('memfd')) ? 'warn' : 'out',
          text: `${String(p.pid).padEnd(8)}${p.memoryFlags.join(', ').padEnd(33)}${p.name}`,
        });
      });
    } else if (cmd === 'fim') {
      activeSensor.fimEvents.forEach((f) => {
        const stateStr = f.remediated ? 'VERIFIED' : f.changeType;
        outLines.push({
          type: !f.remediated && f.changeType !== 'VERIFIED' ? 'warn' : 'ok',
          text: `[${stateStr}] ${f.path} | baseline=${f.baselineHash} observed=${f.observedHash}`,
        });
      });
    } else if (cmd === 'hash') {
      const targetPid = Number(arg);
      const found = allProcs.find((p) => p.pid === targetPid);
      if (!arg || Number.isNaN(targetPid) || !found) {
        outLines.push({ type: 'warn', text: `Usage: hash <pid>. Active PIDs: ${allProcs.map((p) => p.pid).join(', ')}` });
      } else {
        outLines.push(
          { type: 'out', text: `Binary:    ${found.name}` },
          { type: 'out', text: `SHA-256:   ${found.sha256}` },
          { type: found.signed ? 'ok' : 'warn', text: `Signature: ${found.signed ? 'VALID VENDOR SIGNATURE' : 'UNSIGNED / ANONYMOUS MEMORY IMAGE'}` }
        );
      }
    } else if (cmd === 'kill') {
      const targetPid = Number(arg);
      const found = allProcs.find((p) => p.pid === targetPid);
      if (!arg || Number.isNaN(targetPid) || !found) {
        outLines.push({ type: 'warn', text: `Process PID ${arg || '(missing)'} not found on ${activeSensor.hostname}.` });
      } else {
        onKillProcess(activeSensor.id, targetPid);
        outLines.push({
          type: 'ok',
          text: `[SIGKILL] Process ${found.name} (PID ${targetPid}) terminated. Kernel ring-buffer verified exit.`,
        });
        triggerNotice(`Live Response terminated PID ${targetPid} on ${activeSensor.hostname}`);
      }
    } else if (cmd === 'isolate') {
      onQuarantineHost(activeSensor.id);
      outLines.push({
        type: 'ok',
        text: `[QUARANTINE] ${activeSensor.hostname} decoupled from production VLAN. Management mTLS channel preserved.`,
      });
      triggerNotice(`${activeSensor.hostname} isolated via Live Response`);
    } else if (cmd === 'unisolate') {
      onReleaseHost(activeSensor.id);
      outLines.push({
        type: 'ok',
        text: `[RELEASED] Network quarantine lifted on ${activeSensor.hostname}. Normal routing restored.`,
      });
      triggerNotice(`${activeSensor.hostname} released from quarantine`);
    } else if (cmd === 'memdump') {
      onCaptureMemoryDump(activeSensor.id);
      outLines.push({
        type: 'ok',
        text: `[FORENSICS] Volatile RAM snapshot initiated on ${activeSensor.hostname}. Artifact archived in Forensic Vault.`,
      });
      triggerNotice(`Memory image captured for ${activeSensor.hostname}`);
    } else {
      outLines.push({
        type: 'warn',
        text: `Command not recognized: '${trimmed}'. Run 'help' for supported EDR Live Response verbs.`,
      });
    }

    appendTerminalLines(activeSensor.id, outLines);
    setTerminalInput('');
  };

  // Run Fleet or Host YARA Threat Hunt
  const handleRunYaraHunt = () => {
    setIsHunting(true);
    setHuntProgress(15);
    setYaraMatches(null);

    const activeRule = yaraRules.find((r) => r.id === selectedYaraId) || yaraRules[0];
    const targetSensors = huntScope === 'FLEET' ? sensors : [activeSensor];

    const step1 = setTimeout(() => setHuntProgress(58), 260);
    const step2 = setTimeout(() => setHuntProgress(92), 540);
    const step3 = setTimeout(() => {
      const results: YaraMatchResult[] = [];
      const customTerm = customYaraQuery.trim().toLowerCase();

      targetSensors.forEach((s) => {
        const procs = flattenProcesses(s.processTree).filter((p) => p.status !== 'terminated');

        if (customTerm) {
          procs.forEach((p) => {
            if (
              p.cmdline.toLowerCase().includes(customTerm) ||
              p.name.toLowerCase().includes(customTerm) ||
              p.sha256.toLowerCase().includes(customTerm) ||
              p.memoryFlags.some((f) => f.toLowerCase().includes(customTerm))
            ) {
              results.push({
                ruleName: `Custom_Query: "${customYaraQuery.trim()}"`,
                severity: p.riskLevel === 'malicious' ? 'critical' : 'high',
                mitreId: p.mitreTechnique || 'Custom IOC',
                sensorId: s.id,
                hostname: s.hostname,
                ip: s.ip,
                matchedArtifact: `${p.name} (PID ${p.pid})`,
                pid: p.pid,
                offset: '0x004a1c80',
              });
            }
          });
          s.fimEvents.forEach((f) => {
            if (f.path.toLowerCase().includes(customTerm) || f.observedHash.toLowerCase().includes(customTerm)) {
              results.push({
                ruleName: `Custom_Query: "${customYaraQuery.trim()}"`,
                severity: f.severity === 'critical' ? 'critical' : 'high',
                mitreId: 'T1574 / FIM',
                sensorId: s.id,
                hostname: s.hostname,
                ip: s.ip,
                matchedArtifact: `FIM Path: ${f.path}`,
                offset: 'Disk inode #44109',
              });
            }
          });
        } else {
          // Match selected YARA rule deterministically against live sensor state
          if (activeRule.id === 'yara-01') {
            procs
              .filter((p) => p.memoryFlags.some((f) => f.includes('memfd') || f.includes('RWX')))
              .forEach((p) => {
                results.push({
                  ruleName: activeRule.name,
                  severity: activeRule.severity,
                  mitreId: activeRule.mitreId,
                  sensorId: s.id,
                  hostname: s.hostname,
                  ip: s.ip,
                  matchedArtifact: `${p.name} [${p.memoryFlags.join(', ')}]`,
                  pid: p.pid,
                  offset: '0x7f9a04c01000 (anon_memfd)',
                });
              });
          } else if (activeRule.id === 'yara-02') {
            procs
              .filter((p) => p.cmdline.includes('curl') || p.cmdline.includes('/dev/tcp/'))
              .forEach((p) => {
                results.push({
                  ruleName: activeRule.name,
                  severity: activeRule.severity,
                  mitreId: activeRule.mitreId,
                  sensorId: s.id,
                  hostname: s.hostname,
                  ip: s.ip,
                  matchedArtifact: `${p.name} (${p.cmdline.slice(0, 48)}...)`,
                  pid: p.pid,
                  offset: '0x000055a2e018',
                });
              });
          } else if (activeRule.id === 'yara-03') {
            s.fimEvents
              .filter((f) => f.path.includes('ld.so.preload') && !f.remediated)
              .forEach((f) => {
                results.push({
                  ruleName: activeRule.name,
                  severity: activeRule.severity,
                  mitreId: activeRule.mitreId,
                  sensorId: s.id,
                  hostname: s.hostname,
                  ip: s.ip,
                  matchedArtifact: `Modified System Loader: ${f.path}`,
                  offset: 'ext4 /etc/ld.so.preload +0x00',
                });
              });
          } else if (activeRule.id === 'yara-04') {
            s.suspiciousEvents
              .filter((e) => e.process.toLowerCase().includes('lsass'))
              .forEach((e) => {
                results.push({
                  ruleName: activeRule.name,
                  severity: 'medium',
                  mitreId: activeRule.mitreId,
                  sensorId: s.id,
                  hostname: s.hostname,
                  ip: s.ip,
                  matchedArtifact: `${e.process} — ${e.syscall} (verified scanner query)`,
                  pid: e.pid,
                  offset: '0x00007ff71204',
                });
              });
          }
        }
      });

      setHuntProgress(100);
      setYaraMatches(results);
      setIsHunting(false);
      triggerNotice(
        `YARA Threat Hunt completed across ${targetSensors.length} endpoint${targetSensors.length > 1 ? 's' : ''}: ${results.length} match${results.length === 1 ? '' : 'es'}.`
      );
    }, 850);

    return () => {
      clearTimeout(step1);
      clearTimeout(step2);
      clearTimeout(step3);
    };
  };

  // Export Host Forensic Triage Bundle as JSON
  const handleExportTriageBundle = () => {
    const payload = {
      exportedAt: new Date().toISOString(),
      platform: 'AegisCore EDR/XDR Telemetry Engine',
      endpoint: {
        id: activeSensor.id,
        hostname: activeSensor.hostname,
        ip: activeSensor.ip,
        os: activeSensor.os,
        kernelEngine: activeSensor.kernelEngine,
        status: activeSensor.status,
        anomalyScore: activeSensor.anomalyScore,
      },
      preventionPolicy: activeSensor.preventionPolicy,
      suspiciousSyscalls: activeSensor.suspiciousEvents,
      processLineage: activeSensor.processTree,
      fileIntegrityEvents: activeSensor.fimEvents,
      forensicArtifacts: activeSensor.forensicArtifacts,
      fleetBlockedHashes: activeSensor.blockedHashes || [],
    };

    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `edr-forensic-triage-${activeSensor.hostname}-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    triggerNotice(`Exported forensic JSON triage bundle for ${activeSensor.hostname}`);
  };

  const togglePidExpand = (pid: number) => {
    setExpandedPids((prev) => ({ ...prev, [pid]: !prev[pid] }));
  };

  // Recursive Process Tree Renderer
  const renderProcessNode = (node: EdrProcessNode, depth = 0) => {
    const hasChildren = Boolean(node.children && node.children.length > 0);
    const isExpanded = expandedPids[node.pid] ?? true;
    const isBlockedHash = (activeSensor.blockedHashes || []).includes(node.sha256);

    const riskTextColor =
      node.status === 'terminated'
        ? 'text-slate-500 line-through'
        : node.riskLevel === 'malicious'
          ? 'text-red-400'
          : node.riskLevel === 'suspicious'
            ? 'text-amber-400'
            : 'text-slate-100';

    return (
      <div key={node.pid} className="space-y-1.5">
        <div
          style={{ marginLeft: `${depth * 18}px` }}
          className={`p-3 rounded-lg border transition-colors ${
            node.status === 'terminated'
              ? 'bg-slate-950/40 border-slate-800/50 opacity-65'
              : node.riskLevel === 'malicious'
                ? 'bg-red-950/20 border-red-900/70'
                : node.riskLevel === 'suspicious'
                  ? 'bg-amber-950/15 border-amber-900/60'
                  : 'bg-slate-950 border-slate-800/80'
          }`}
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-start gap-2 min-w-0">
              {hasChildren ? (
                <button
                  type="button"
                  onClick={() => togglePidExpand(node.pid)}
                  className="mt-0.5 text-slate-400 hover:text-slate-200 transition-colors shrink-0"
                  aria-label={isExpanded ? 'Collapse child processes' : 'Expand child processes'}
                >
                  {isExpanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                </button>
              ) : (
                <span className="w-4 h-4 shrink-0 inline-block" />
              )}

              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                  <span className={`font-mono font-bold ${riskTextColor}`}>{node.name}</span>
                  <span className="text-slate-400 font-mono tabular-nums">
                    PID {node.pid} · PPID {node.ppid} · {node.user}
                  </span>
                  <span className="text-slate-500">·</span>
                  <span
                    className={`font-mono text-[11px] font-semibold ${
                      node.status === 'terminated'
                        ? 'text-slate-500'
                        : node.status === 'suspended'
                          ? 'text-amber-300'
                          : node.riskLevel === 'malicious'
                            ? 'text-red-400'
                            : 'text-emerald-400'
                    }`}
                  >
                    {node.status === 'terminated'
                      ? 'Terminated'
                      : node.status === 'suspended'
                        ? 'Suspended (SIGSTOP)'
                        : node.riskLevel === 'malicious'
                          ? 'Malicious Behavior'
                          : node.riskLevel === 'suspicious'
                            ? 'Suspicious'
                            : 'Running'}
                  </span>
                </div>

                <div className="font-mono text-[11px] text-slate-400 mt-1 break-all">
                  {node.cmdline}
                </div>

                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] font-mono text-slate-400 mt-1.5">
                  <span>
                    SHA-256: <span className="text-slate-300">{node.sha256.slice(0, 16)}...</span>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className={node.signed ? 'text-emerald-400' : 'text-amber-400'}>
                    {node.signed ? 'Signed Binary' : 'Unsigned / Fileless'}
                  </span>
                  {node.mitreTechnique && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="text-red-300">MITRE {node.mitreTechnique}</span>
                    </>
                  )}
                  <span aria-hidden="true">·</span>
                  <span className="text-cyan-300">{node.memoryFlags.join(' / ')}</span>
                </div>

                {node.openSockets && node.openSockets.length > 0 && (
                  <div className="text-[11px] font-mono text-sky-300 mt-1">
                    Sockets: {node.openSockets.join('  |  ')}
                  </div>
                )}
              </div>
            </div>

            {node.status !== 'terminated' && node.pid > 1000 && (
              <div className="flex items-center gap-1.5 shrink-0 pl-6 sm:pl-0">
                <button
                  type="button"
                  onClick={() =>
                    handleAction(
                      `${node.status === 'suspended' ? 'Resumed' : 'Suspended'} PID ${node.pid} (${node.name})`,
                      () => onSuspendProcess(activeSensor.id, node.pid)
                    )
                  }
                  className="px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md transition-colors flex items-center gap-1 whitespace-nowrap shrink-0"
                >
                  {node.status === 'suspended' ? (
                    <>
                      <Play className="w-3 h-3 text-emerald-400" />
                      Resume
                    </>
                  ) : (
                    <>
                      <Pause className="w-3 h-3 text-amber-400" />
                      Suspend
                    </>
                  )}
                </button>

                <button
                  type="button"
                  disabled={isBlockedHash}
                  onClick={() =>
                    handleAction(
                      `SHA-256 ${node.sha256.slice(0, 12)}... added to fleet-wide EDR blocklist`,
                      () => onBlockHashFleetWide(node.sha256, node.name)
                    )
                  }
                  className="px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-slate-200 border border-slate-700 rounded-md transition-colors flex items-center gap-1 whitespace-nowrap shrink-0"
                >
                  <Hash className="w-3 h-3 text-cyan-400" />
                  {isBlockedHash ? 'Hash Blocked' : 'Block Hash'}
                </button>

                <button
                  type="button"
                  onClick={() =>
                    handleAction(
                      `PID ${node.pid} (${node.name}) terminated via SIGKILL. Process lineage pruned.`,
                      () => onKillProcess(activeSensor.id, node.pid)
                    )
                  }
                  className="px-2.5 py-1 text-[11px] font-semibold bg-red-600 hover:bg-red-500 text-white rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  Kill PID
                </button>
              </div>
            )}
          </div>
        </div>

        {hasChildren && isExpanded && (
          <div className="space-y-1.5">
            {node.children!.map((child) => renderProcessNode(child, depth + 1))}
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <Cpu className="w-5 h-5 text-cyan-400" />
            Enterprise EDR / XDR Command & Live Response Workbench
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Kernel syscall hooking, interactive process lineage, remote live response shell, fleet YARA hunting, and file integrity enforcement
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {actionNotice && (
            <div className="px-3 py-1.5 bg-emerald-950/90 border border-emerald-800 text-emerald-300 text-xs rounded-lg flex items-center gap-2 font-mono">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span>{actionNotice}</span>
            </div>
          )}
          <button
            type="button"
            data-testid="edr-export-stix21-fim-btn"
            onClick={() => void handleExportStix21WithFim()}
            className="px-3 py-1.5 rounded-lg border border-cyan-700/80 bg-cyan-950/70 hover:bg-cyan-900/75 text-cyan-100 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer tabular-nums"
            title="One-click STIX 2.1 threat intelligence JSON bundle export combining all active IOCs and fleet FIM anomalies"
          >
            <FileJson className="w-3.5 h-3.5 text-cyan-300 shrink-0" />
            <span>Export STIX 2.1 ({INITIAL_IOCS.length} IOCs + {totalFimAnomalies} FIM)</span>
          </button>
        </div>
      </div>

      {/* Fleet-Wide EDR KPI Summary Strip (Flat hairline structure, tabular numerals) */}
      <div className="grid grid-cols-2 md:grid-cols-5 border border-slate-800 rounded-xl bg-slate-900/80 divide-y md:divide-y-0 md:divide-x divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-400">Managed Endpoints</div>
          <div className="text-xl font-bold font-mono tabular-nums text-slate-100 mt-1">
            {sensors.length}
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">eBPF · Capsicum · Sysmon</div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-400">Elevated Risk Hosts</div>
          <div className={`text-xl font-bold font-mono tabular-nums mt-1 ${highRiskHosts > 0 ? 'text-amber-400' : 'text-emerald-400'}`}>
            {highRiskHosts}
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">Anomaly score ≥ 50</div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-400">Active Kernel Alerts</div>
          <div className="text-xl font-bold font-mono tabular-nums text-red-400 mt-1">
            {totalSuspiciousEvents}
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">Syscall & memory events</div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-400">Unremediated FIM Drift</div>
          <div className={`text-xl font-bold font-mono tabular-nums mt-1 ${unremediatedFimDrift > 0 ? 'text-red-400' : 'text-emerald-400'}`}>
            {unremediatedFimDrift}
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">Critical path integrity checks</div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-400">Containment State</div>
          <div className="text-xl font-bold font-mono tabular-nums text-cyan-400 mt-1">
            {quarantinedHosts} <span className="text-xs font-normal text-slate-400">isolated · {blockedHashesCount} hashes</span>
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">VLAN 999 & fleet blocklist</div>
        </div>
      </div>

      {/* Main Split Workspace: Left Sensor Roster + Right EDR Workbench */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Column: Endpoint Fleet Roster & Filters */}
        <div className="lg:col-span-4 space-y-3">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Filter by hostname, IP, OS, engine..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/60"
            />
          </div>

          {/* Interactive OS & Status Filter Controls */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg">
              {(['ALL', 'Linux', 'BSD', 'Windows'] as const).map((os) => (
                <button
                  key={os}
                  type="button"
                  onClick={() => setOsFilter(os)}
                  className={`px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    osFilter === os
                      ? 'bg-slate-800 text-cyan-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {os === 'ALL' ? 'All OS' : os}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg">
              {(['ALL', 'warning', 'quarantined'] as const).map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStatusFilter(st)}
                  className={`px-2 py-1 text-[11px] font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    statusFilter === st
                      ? 'bg-slate-800 text-cyan-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {st === 'ALL' ? 'All' : st === 'warning' ? 'Alert' : 'Isolated'}
                </button>
              ))}
            </div>
          </div>

          {/* Endpoint List */}
          <div className="border border-slate-800 rounded-xl bg-slate-900 divide-y divide-slate-800 overflow-hidden">
            {filteredSensors.length === 0 ? (
              <div className="p-6 text-center space-y-2">
                <div className="text-xs font-medium text-slate-300">No endpoints match active filters</div>
                <button
                  type="button"
                  onClick={() => {
                    setSearchTerm('');
                    setOsFilter('ALL');
                    setStatusFilter('ALL');
                  }}
                  className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg"
                >
                  Reset Filters
                </button>
              </div>
            ) : (
              filteredSensors.map((sensor) => {
                const isSelected = sensor.id === activeSensor.id;
                const driftCount = sensor.fimEvents.filter(
                  (f) => f.changeType !== 'VERIFIED' && !f.remediated
                ).length;

                return (
                  <button
                    key={sensor.id}
                    type="button"
                    onClick={() => onSelectSensor(sensor.id)}
                    className={`w-full text-left p-3.5 transition-colors block ${
                      isSelected ? 'bg-slate-800/80' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`text-xs font-bold truncate ${
                          isSelected ? 'text-cyan-300' : 'text-slate-100'
                        }`}
                      >
                        {sensor.hostname}
                      </span>
                      <span
                        className={`text-[11px] font-mono font-semibold shrink-0 ${
                          sensor.status === 'quarantined'
                            ? 'text-red-400'
                            : sensor.status === 'warning'
                              ? 'text-amber-400'
                              : 'text-emerald-400'
                        }`}
                      >
                        {sensor.status === 'quarantined'
                          ? 'Isolated'
                          : sensor.status === 'warning'
                            ? 'Warning'
                            : 'Online'}
                      </span>
                    </div>

                    <div className="text-[11px] text-slate-400 font-mono mt-1">
                      {sensor.ip} · {sensor.os}
                    </div>

                    <div className="flex items-center justify-between mt-2 text-[11px] font-mono text-slate-400">
                      <span className="truncate">{sensor.kernelEngine}</span>
                      <span
                        className={`font-semibold tabular-nums shrink-0 ${
                          sensor.anomalyScore >= 60
                            ? 'text-red-400'
                            : sensor.anomalyScore >= 30
                              ? 'text-amber-300'
                              : 'text-slate-300'
                        }`}
                      >
                        Risk {sensor.anomalyScore}/100
                      </span>
                    </div>

                    {driftCount > 0 && (
                      <div className="text-[11px] font-mono text-red-400 mt-1">
                        {driftCount} unremediated FIM drift alert{driftCount > 1 ? 's' : ''}
                      </div>
                    )}
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Right Column: Active Endpoint Deep-Dive Workbench */}
        <div className="lg:col-span-8 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          {/* Active Host Action Header */}
          <div className="p-5 border-b border-slate-800 space-y-4">
            <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-base font-bold text-slate-100">{activeSensor.hostname}</h2>
                  <span className="text-xs font-mono text-slate-400">{activeSensor.ip}</span>
                  <span className="text-slate-600">·</span>
                  <span
                    className={`text-xs font-mono font-semibold ${
                      activeSensor.status === 'quarantined'
                        ? 'text-red-400'
                        : activeSensor.status === 'warning'
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                    }`}
                  >
                    {activeSensor.status === 'quarantined'
                      ? 'Quarantined (VLAN 999)'
                      : activeSensor.status === 'warning'
                        ? 'Active Threat Detection'
                        : 'Nominal Enforcement'}
                  </span>
                </div>
                <div className="text-xs text-slate-400 font-mono mt-1">
                  {activeSensor.os} · Agent {activeSensor.agentVersion} · {activeSensor.kernelEngine} · Uptime {activeSensor.uptime}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleExportTriageBundle}
                  className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5 text-cyan-400" />
                  Export Triage JSON
                </button>

                <button
                  type="button"
                  onClick={() =>
                    handleAction(
                      `Volatile RAM dump captured for ${activeSensor.hostname} and logged in Forensic Vault`,
                      () => onCaptureMemoryDump(activeSensor.id)
                    )
                  }
                  className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  <Camera className="w-3.5 h-3.5 text-slate-300" />
                  Capture RAM
                </button>

                {activeSensor.status === 'quarantined' ? (
                  <button
                    type="button"
                    onClick={() =>
                      handleAction(
                        `Host ${activeSensor.hostname} released from VLAN 999 quarantine.`,
                        () => onReleaseHost(activeSensor.id)
                      )
                    }
                    className="px-3 py-1.5 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
                  >
                    <Unlock className="w-3.5 h-3.5" />
                    Release Host
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() =>
                      handleAction(
                        `Host ${activeSensor.hostname} isolated to VLAN 999. Management mTLS maintained.`,
                        () => onQuarantineHost(activeSensor.id)
                      )
                    }
                    className="px-3 py-1.5 text-xs font-semibold bg-red-600 hover:bg-red-500 text-white rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
                  >
                    <Ban className="w-3.5 h-3.5" />
                    Quarantine Host
                  </button>
                )}
              </div>
            </div>

            {/* Compact Telemetry Readout Line */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-3 border-t border-slate-800 text-xs font-mono">
              <div>
                <span className="text-slate-400 block text-[11px]">CPU Utilization</span>
                <span className="text-slate-100 font-semibold tabular-nums text-sm">
                  {activeSensor.cpuUsage}%
                </span>
              </div>
              <div>
                <span className="text-slate-400 block text-[11px]">Memory Allocated</span>
                <span className="text-slate-100 font-semibold tabular-nums text-sm">
                  {activeSensor.memoryUsage}%
                </span>
              </div>
              <div>
                <span className="text-slate-400 block text-[11px]">Active Processes</span>
                <span className="text-slate-100 font-semibold tabular-nums text-sm">
                  {activeSensor.activePidsCount} PIDs
                </span>
              </div>
              <div>
                <span className="text-slate-400 block text-[11px]">Sensor RTT Latency</span>
                <span className="text-emerald-400 font-semibold tabular-nums text-sm">
                  {activeSensor.latencyMs} ms
                </span>
              </div>
            </div>
          </div>

          {/* Workspace Capability Tabs */}
          <div className="px-5 py-2.5 bg-slate-950/60 border-b border-slate-800 flex items-center gap-1.5 overflow-x-auto">
            <button
              type="button"
              onClick={() => setActiveWorkspaceTab('process_tree')}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
                activeWorkspaceTab === 'process_tree'
                  ? 'bg-slate-800 text-cyan-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <GitBranch className="w-3.5 h-3.5" />
              Process Tree & Syscalls
            </button>

            <button
              type="button"
              onClick={() => setActiveWorkspaceTab('live_response')}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
                activeWorkspaceTab === 'live_response'
                  ? 'bg-slate-800 text-cyan-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Terminal className="w-3.5 h-3.5" />
              Live Response Shell
            </button>

            <button
              type="button"
              onClick={() => setActiveWorkspaceTab('yara_hunt')}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
                activeWorkspaceTab === 'yara_hunt'
                  ? 'bg-slate-800 text-cyan-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <ScanSearch className="w-3.5 h-3.5" />
              YARA & IOC Threat Hunt
            </button>

            <button
              type="button"
              onClick={() => setActiveWorkspaceTab('fim_policies')}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
                activeWorkspaceTab === 'fim_policies'
                  ? 'bg-slate-800 text-cyan-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <SlidersHorizontal className="w-3.5 h-3.5" />
              FIM, Policies &amp; Vault
            </button>

            <button
              type="button"
              onClick={() => setActiveWorkspaceTab('vendor_connectors')}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
                activeWorkspaceTab === 'vendor_connectors'
                  ? 'bg-slate-800 text-emerald-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Plug className="w-3.5 h-3.5" />
              EDR / XDR / NDR Connectors (9)
            </button>
          </div>

          {/* TAB 1: Process Lineage Tree & Intercepted Syscalls */}
          {activeWorkspaceTab === 'process_tree' && (
            <div className="p-5 space-y-6">
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold text-slate-200">
                    Hierarchical Process Execution Lineage
                  </h3>
                  <span className="text-[11px] font-mono text-slate-400">
                    {flattenProcesses(activeSensor.processTree).length} traced nodes
                  </span>
                </div>

                <div className="space-y-2">
                  {activeSensor.processTree.map((rootNode) => renderProcessNode(rootNode, 0))}
                </div>
              </div>

              <div className="pt-5 border-t border-slate-800 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold text-slate-200">
                    Intercepted Kernel Syscall Detections
                  </h3>
                  <span className="text-[11px] font-mono text-slate-400">
                    {activeSensor.suspiciousEvents.length} active alert{activeSensor.suspiciousEvents.length === 1 ? '' : 's'}
                  </span>
                </div>

                {activeSensor.suspiciousEvents.length === 0 ? (
                  <div className="p-5 rounded-lg border border-slate-800 bg-slate-950/60 text-center text-xs text-slate-400">
                    All suspicious kernel syscall anomalies on {activeSensor.hostname} have been neutralized.
                  </div>
                ) : (
                  <div className="divide-y divide-slate-800 border border-slate-800 rounded-lg bg-slate-950 overflow-hidden">
                    {activeSensor.suspiciousEvents.map((evt, idx) => (
                      <div key={idx} className="p-3.5 space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="flex items-center gap-2 font-mono">
                            <span className="font-bold text-slate-100">{evt.process}</span>
                            <span className="text-slate-400">
                              PID {evt.pid} · PPID {evt.parentPid}
                            </span>
                            <span className="text-slate-600">·</span>
                            <span
                              className={
                                evt.severity === 'critical'
                                  ? 'text-red-400 font-semibold'
                                  : evt.severity === 'high'
                                    ? 'text-amber-400 font-semibold'
                                    : 'text-slate-300'
                              }
                            >
                              {evt.severity.toUpperCase()}
                            </span>
                          </div>

                          <button
                            type="button"
                            onClick={() =>
                              handleAction(
                                `PID ${evt.pid} (${evt.process}) terminated via SIGKILL.`,
                                () => onKillProcess(activeSensor.id, evt.pid)
                              )
                            }
                            className="px-2.5 py-1 text-[11px] font-semibold bg-red-950 hover:bg-red-900 text-red-200 border border-red-800 rounded-md transition-colors whitespace-nowrap shrink-0"
                          >
                            Terminate PID
                          </button>
                        </div>

                        <p className="text-xs text-slate-300 leading-relaxed">{evt.details}</p>

                        <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                          <span>
                            Syscall Hook: <code className="text-cyan-400">{evt.syscall}</code>
                          </span>
                          <span className="tabular-nums">{evt.timestamp}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 2: Interactive Live Response Shell */}
          {activeWorkspaceTab === 'live_response' && (
            <div className="p-5 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h3 className="text-xs font-semibold text-slate-200">
                    Authenticated Remote Live Response Console
                  </h3>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    Execute real-time forensic queries and containment commands over mTLS against {activeSensor.hostname}
                  </p>
                </div>

                {/* Quick Forensic Command Presets */}
                <div className="flex flex-wrap items-center gap-1.5">
                  {['ps', 'netstat', 'lsof', 'fim', 'memdump'].map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => executeLiveCommand(preset)}
                      className="px-2.5 py-1 text-[11px] font-mono bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0"
                    >
                      {preset}
                    </button>
                  ))}
                </div>
              </div>

              {/* Terminal Viewport */}
              <div className="bg-slate-950 border border-slate-800 rounded-lg overflow-hidden font-mono text-xs">
                <div className="px-3.5 py-2 border-b border-slate-800 bg-slate-900/70 flex items-center justify-between text-[11px] text-slate-400">
                  <span>
                    mTLS Session · {activeSensor.hostname} ({activeSensor.ip})
                  </span>
                  <span>{activeSensor.kernelEngine}</span>
                </div>

                <div className="p-4 h-72 overflow-y-auto space-y-1.5">
                  {activeTerminalLines.map((line) => (
                    <div
                      key={line.id}
                      className={`whitespace-pre-wrap break-all leading-relaxed ${
                        line.type === 'cmd'
                          ? 'text-cyan-300 font-semibold pt-1'
                          : line.type === 'warn'
                            ? 'text-amber-300'
                            : line.type === 'ok'
                              ? 'text-emerald-400'
                              : 'text-slate-300'
                      }`}
                    >
                      {line.text}
                    </div>
                  ))}
                  <div ref={terminalEndRef} />
                </div>

                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    executeLiveCommand(terminalInput);
                  }}
                  className="border-t border-slate-800 bg-slate-900/50 px-3.5 py-2.5 flex items-center gap-2"
                >
                  <span className="text-cyan-400 shrink-0 select-none">
                    {activeSensor.os.includes('Windows') ? 'PS>' : '#'}
                  </span>
                  <input
                    type="text"
                    value={terminalInput}
                    onChange={(e) => setTerminalInput(e.target.value)}
                    placeholder="Enter command (help, ps, netstat, lsof, fim, hash 49102, kill 49102, isolate)..."
                    className="flex-1 bg-transparent text-slate-100 placeholder-slate-500 focus:outline-none text-xs font-mono"
                  />
                  <button
                    type="submit"
                    className="px-3 py-1 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md transition-colors whitespace-nowrap shrink-0"
                  >
                    Run
                  </button>
                </form>
              </div>
            </div>
          )}

          {/* TAB 3: YARA & IOC Fleet Threat Hunting */}
          {activeWorkspaceTab === 'yara_hunt' && (
            <div className="p-5 space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h3 className="text-xs font-semibold text-slate-200">
                    On-Demand YARA Memory & Disk Threat Hunting
                  </h3>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    Sweep volatile process memory, anonymous memfd descriptors, and system libraries across endpoints
                  </p>
                </div>

                <div className="flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg">
                  <button
                    type="button"
                    onClick={() => setHuntScope('FLEET')}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                      huntScope === 'FLEET' ? 'bg-slate-800 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    Full Fleet ({sensors.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setHuntScope('HOST')}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                      huntScope === 'HOST' ? 'bg-slate-800 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    Current Host Only
                  </button>
                </div>
              </div>

              {/* Rule Selector + Custom IOC Input */}
              <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
                <div className="md:col-span-5 space-y-2">
                  <div className="text-[11px] font-medium text-slate-400">Built-In Detection Signatures</div>
                  <div className="border border-slate-800 rounded-lg bg-slate-950 divide-y divide-slate-800 overflow-hidden">
                    {yaraRules.map((rule) => (
                      <button
                        key={rule.id}
                        type="button"
                        onClick={() => {
                          setSelectedYaraId(rule.id);
                          setCustomYaraQuery('');
                        }}
                        className={`w-full text-left p-3 transition-colors block ${
                          selectedYaraId === rule.id && !customYaraQuery
                            ? 'bg-slate-800/80'
                            : 'hover:bg-slate-900'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="font-mono font-semibold text-slate-100 truncate">
                            {rule.name}
                          </span>
                          <span
                            className={`font-mono text-[10px] font-semibold shrink-0 ${
                              rule.severity === 'critical' ? 'text-red-400' : 'text-amber-400'
                            }`}
                          >
                            {rule.severity.toUpperCase()}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-400 mt-1">
                          {rule.category} · {rule.mitreId}
                        </div>
                      </button>
                    ))}
                  </div>
                </div>

                <div className="md:col-span-7 space-y-3">
                  <div>
                    <div className="text-[11px] font-medium text-slate-400 mb-1.5">
                      Active YARA Rule Preview
                    </div>
                    <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-cyan-300 overflow-x-auto leading-relaxed">
                      {(yaraRules.find((r) => r.id === selectedYaraId) || yaraRules[0]).ruleDefinition}
                    </pre>
                  </div>

                  <div className="space-y-1.5">
                    <label className="text-[11px] font-medium text-slate-400 block">
                      Or Run Custom IOC / String / Hash Sweep (overrides rule selection)
                    </label>
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        value={customYaraQuery}
                        onChange={(e) => setCustomYaraQuery(e.target.value)}
                        placeholder="e.g. memfd, curl, ld.so.preload, 198.51.100.187, or SHA-256 prefix..."
                        className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500/60"
                      />
                      <button
                        type="button"
                        disabled={isHunting}
                        onClick={handleRunYaraHunt}
                        className="px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
                      >
                        <ScanSearch className="w-3.5 h-3.5" />
                        {isHunting ? 'Scanning...' : 'Run Hunt'}
                      </button>
                    </div>
                  </div>
                </div>
              </div>

              {/* Scan Progress Bar */}
              {isHunting && (
                <div className="space-y-1.5">
                  <div className="flex justify-between text-[11px] font-mono text-slate-400">
                    <span>Evaluating eBPF memory pages & filesystem descriptors...</span>
                    <span className="tabular-nums">{huntProgress}%</span>
                  </div>
                  <div className="h-1.5 w-full bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                    <div
                      className="h-full bg-cyan-400 transition-all duration-300"
                      style={{ width: `${huntProgress}%` }}
                    />
                  </div>
                </div>
              )}

              {/* Hunt Results Table */}
              {yaraMatches !== null && (
                <div className="space-y-2.5 pt-2 border-t border-slate-800">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-slate-200">
                      Threat Hunt Results
                    </span>
                    <span className="font-mono text-slate-400 tabular-nums">
                      {yaraMatches.length} hit{yaraMatches.length === 1 ? '' : 's'} identified
                    </span>
                  </div>

                  {yaraMatches.length === 0 ? (
                    <div className="p-4 rounded-lg border border-emerald-900/60 bg-emerald-950/20 text-xs text-emerald-300 flex items-center gap-2">
                      <ShieldCheck className="w-4 h-4 shrink-0" />
                      <span>Zero matches detected across scanned endpoints. Fleet memory and filesystem verified clean for this signature.</span>
                    </div>
                  ) : (
                    <div className="border border-slate-800 rounded-lg bg-slate-950 divide-y divide-slate-800 overflow-hidden">
                      {yaraMatches.map((m, i) => (
                        <div key={i} className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                          <div className="space-y-1 min-w-0">
                            <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                              <span className="font-bold text-red-400">{m.ruleName}</span>
                              <span className="text-slate-500">·</span>
                              <span className="text-slate-100">{m.hostname}</span>
                              <span className="text-slate-400">({m.ip})</span>
                              <span className="text-slate-500">·</span>
                              <span className="text-amber-300">{m.mitreId}</span>
                            </div>
                            <div className="text-xs font-mono text-slate-300 break-all">
                              Artifact: {m.matchedArtifact} · Offset: {m.offset}
                            </div>
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            {m.pid && (
                              <button
                                type="button"
                                onClick={() =>
                                  handleAction(
                                    `Terminated matched PID ${m.pid} on ${m.hostname}`,
                                    () => onKillProcess(m.sensorId, m.pid!)
                                  )
                                }
                                className="px-2.5 py-1 text-[11px] font-semibold bg-red-600 hover:bg-red-500 text-white rounded-md transition-colors whitespace-nowrap shrink-0"
                              >
                                Kill PID {m.pid}
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() =>
                                handleAction(
                                  `Quarantined matched host ${m.hostname} to VLAN 999`,
                                  () => onQuarantineHost(m.sensorId)
                                )
                              }
                              className="px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0"
                            >
                              Isolate Host
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* TAB 4: File Integrity Monitoring, Kernel Prevention Policies & Forensic Vault */}
          {activeWorkspaceTab === 'fim_policies' && (
            <div className="p-5 space-y-6">
              {/* File Integrity Monitoring Table */}
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                    <FileWarning className="w-3.5 h-3.5 text-amber-400" />
                    File Integrity Monitoring (FIM) Drift Ledger
                  </h3>
                  <span className="text-[11px] font-mono text-slate-400">
                    {activeSensor.fimEvents.length} watched paths
                  </span>
                </div>

                <div className="border border-slate-800 rounded-lg bg-slate-950 overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs font-mono">
                    <thead>
                      <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                        <th className="py-2.5 px-3 font-medium">Monitored Path</th>
                        <th className="py-2.5 px-3 font-medium">State</th>
                        <th className="py-2.5 px-3 font-medium">Observed Hash</th>
                        <th className="py-2.5 px-3 font-medium">Actor</th>
                        <th className="py-2.5 px-3 font-medium text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {activeSensor.fimEvents.map((fim) => {
                        const isClean = fim.changeType === 'VERIFIED' || fim.remediated;
                        return (
                          <tr key={fim.id} className="hover:bg-slate-900/60">
                            <td className="py-2.5 px-3 text-slate-100">{fim.path}</td>
                            <td className="py-2.5 px-3">
                              <span
                                className={
                                  isClean
                                    ? 'text-emerald-400'
                                    : fim.severity === 'critical'
                                      ? 'text-red-400 font-semibold'
                                      : 'text-amber-400 font-semibold'
                                }
                              >
                                {isClean ? 'Baseline Verified' : fim.changeType.replace('_', ' ')}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-slate-400">{fim.observedHash}</td>
                            <td className="py-2.5 px-3 text-slate-300">{fim.modifiedBy}</td>
                            <td className="py-2.5 px-3 text-right">
                              {isClean ? (
                                <span className="text-slate-500 text-[11px]">No action needed</span>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() =>
                                    handleAction(
                                      `Restored cryptographic baseline for ${fim.path} on ${activeSensor.hostname}`,
                                      () => onRemediateFim(activeSensor.id, fim.id)
                                    )
                                  }
                                  className="px-2.5 py-1 text-[11px] font-medium bg-cyan-950 hover:bg-cyan-900 text-cyan-200 border border-cyan-800 rounded-md transition-colors inline-flex items-center gap-1 whitespace-nowrap"
                                >
                                  <RotateCcw className="w-3 h-3" />
                                  Restore Baseline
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

              {/* Active Kernel Prevention Policy Controls */}
              <div className="pt-5 border-t border-slate-800 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5 text-cyan-400" />
                    Real-Time Kernel Prevention Policies
                  </h3>
                  <span className="text-[11px] font-mono text-slate-400">
                    Enforced via {activeSensor.kernelEngine}
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  {(
                    [
                      {
                        key: 'blockMemfdExecution',
                        label: 'Block Fileless memfd_create Execution',
                        desc: 'Reject anonymous ELF mappings lacking verified disk inode.',
                      },
                      {
                        key: 'ptraceAntiInjection',
                        label: 'Enforce ptrace Anti-Injection Shield',
                        desc: 'Deny cross-process memory writes and remote thread injection.',
                      },
                      {
                        key: 'autoQuarantineOnHighScore',
                        label: 'Auto-Quarantine on Risk Score > 80',
                        desc: 'Decouple host network interfaces automatically on critical alerts.',
                      },
                      {
                        key: 'ransomwareCanaryShield',
                        label: 'Ransomware Canary File Protection',
                        desc: 'Freeze processes triggering rapid entropy spikes on decoy files.',
                      },
                      {
                        key: 'blockUnsignedBinaries',
                        label: 'Strict Unsigned Binary Block',
                        desc: 'Prevent execution of binaries without valid vendor signature.',
                      },
                    ] as const
                  ).map((item) => {
                    const enabled = activeSensor.preventionPolicy[item.key];
                    return (
                      <div
                        key={item.key}
                        className="p-3.5 rounded-lg border border-slate-800 bg-slate-950 flex items-start justify-between gap-3"
                      >
                        <div>
                          <div className="text-xs font-semibold text-slate-100">{item.label}</div>
                          <p className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">
                            {item.desc}
                          </p>
                        </div>
                        <button
                          type="button"
                          role="switch"
                          aria-checked={enabled}
                          onClick={() =>
                            handleAction(
                              `${item.label} ${enabled ? 'disabled' : 'enabled'} on ${activeSensor.hostname}`,
                              () => onTogglePolicy(activeSensor.id, item.key)
                            )
                          }
                          className={`px-2.5 py-1 text-[11px] font-mono font-semibold rounded-md border transition-colors whitespace-nowrap shrink-0 ${
                            enabled
                              ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                              : 'bg-slate-900 text-slate-400 border-slate-700 hover:text-slate-200'
                          }`}
                        >
                          {enabled ? 'Enforcing' : 'Audit Only'}
                        </button>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Forensic Artifact Vault */}
              <div className="pt-5 border-t border-slate-800 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                    <HardDrive className="w-3.5 h-3.5 text-slate-400" />
                    Captured Forensic Artifact Vault
                  </h3>
                  <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                    {activeSensor.forensicArtifacts.length} archived artifact{activeSensor.forensicArtifacts.length === 1 ? '' : 's'}
                  </span>
                </div>

                {activeSensor.forensicArtifacts.length === 0 ? (
                  <div className="p-4 rounded-lg border border-slate-800 bg-slate-950 text-xs text-slate-400 flex items-center justify-between gap-3">
                    <span>No memory images or triage bundles captured yet for this endpoint.</span>
                    <button
                      type="button"
                      onClick={() =>
                        handleAction(
                          `Volatile RAM dump captured for ${activeSensor.hostname}`,
                          () => onCaptureMemoryDump(activeSensor.id)
                        )
                      }
                      className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-md whitespace-nowrap shrink-0"
                    >
                      Capture First Snapshot
                    </button>
                  </div>
                ) : (
                  <div className="border border-slate-800 rounded-lg bg-slate-950 divide-y divide-slate-800">
                    {activeSensor.forensicArtifacts.map((art) => (
                      <div key={art.id} className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                        <div className="space-y-0.5 min-w-0">
                          <div className="flex items-center gap-2 font-mono">
                            <span className="text-cyan-400 font-semibold">{art.type.replace('_', ' ')}</span>
                            <span className="text-slate-500">·</span>
                            <span className="text-slate-100 truncate">{art.path}</span>
                          </div>
                          <div className="text-[11px] text-slate-400 font-mono">
                            {art.sizeMb.toFixed(1)} MB · Captured {art.capturedAt} · SHA-256 {art.sha256.slice(0, 14)}...
                          </div>
                          <div className="text-[11px] text-slate-300">{art.analystNote}</div>
                        </div>

                        <button
                          type="button"
                          onClick={handleExportTriageBundle}
                          className="px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md transition-colors flex items-center gap-1 whitespace-nowrap shrink-0"
                        >
                          <Download className="w-3 h-3 text-cyan-400" />
                          Download Manifest
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 5: Multi-Vendor EDR / XDR / NDR / PAM Connector Hub */}
          {activeWorkspaceTab === 'vendor_connectors' && (
            <div className="p-5">
              <EdrXdrVendorConnectorsPanel
                onFeedback={(msg) => {
                  setActionNotice(msg);
                  window.setTimeout(() => setActionNotice(null), 5000);
                }}
              />
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
