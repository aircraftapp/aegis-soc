import React, { useMemo, useState } from 'react';
import {
  Camera,
  Cpu,
  Radio,
  ShieldAlert,
  ShieldCheck,
  KeyRound,
  AlertTriangle,
  RefreshCw,
  Download,
  Lock,
  Search,
  CheckCircle2,
  Wifi,
  Ban,
  Wrench,
  Network,
  Database,
} from 'lucide-react';
import {
  DEFAULT_CREDENTIAL_PATTERNS,
  DiscoveredIotDevice,
  INITIAL_DISCOVERED_IOT_DEVICES,
  IotDeviceCategory,
  KNOWN_IOT_VULNERABILITY_DB,
  LOCAL_SUBNET_PRESETS,
  ROGUE_DISCOVERY_CANDIDATES,
} from '../data/iotDiscoveryData';

interface IotDeviceDiscoveryModuleProps {
  onAuditEvent?: (
    summary: string,
    targetScope: string,
    verdict: 'VERIFIED' | 'TAMPERED' | 'QUARANTINED'
  ) => void;
}

type IotFilterMode =
  | 'ALL'
  | 'IP Camera'
  | 'Sensor'
  | 'Industrial Controller'
  | 'DEFAULT_CREDS'
  | 'OUTDATED_FIRMWARE'
  | 'DARKNET_FLAGGED';

function isValidRfc1918Cidr(input: string): boolean {
  const trimmed = input.trim();
  const match = trimmed.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
  if (!match) return false;
  const [a, b, c, d, mask] = match.slice(1).map(Number);
  if ([a, b, c, d].some((oct) => oct < 0 || oct > 255) || mask < 8 || mask > 30) {
    return false;
  }
  const isPrivate10 = a === 10;
  const isPrivate172 = a === 172 && b >= 16 && b <= 31;
  const isPrivate192 = a === 192 && b === 168;
  return isPrivate10 || isPrivate172 || isPrivate192;
}

export const IotDeviceDiscoveryModule: React.FC<IotDeviceDiscoveryModuleProps> = ({
  onAuditEvent,
}) => {
  const [devices, setDevices] = useState<DiscoveredIotDevice[]>(INITIAL_DISCOVERED_IOT_DEVICES);
  const [targetCidr, setTargetCidr] = useState<string>(LOCAL_SUBNET_PRESETS[0].cidr);
  const [cidrError, setCidrError] = useState<string | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgressPct, setScanProgressPct] = useState<number>(0);
  const [scanStageText, setScanStageText] = useState<string>('');
  const [rogueDiscoverIndex, setRogueDiscoverIndex] = useState(0);
  const [lastScanUtc, setLastScanUtc] = useState<string>('2026-11-29T11:45:00Z');
  const [lastScannedRange, setLastScannedRange] = useState<string>('10.42.18.0/24 · 10.88.4.0/24');
  const [filterMode, setFilterMode] = useState<IotFilterMode>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedDeviceId, setSelectedDeviceId] = useState<string>(INITIAL_DISCOVERED_IOT_DEVICES[0].id);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  const showNotice = (msg: string) => {
    setStatusBanner(msg);
    setTimeout(() => setStatusBanner(null), 5500);
  };

  // Metrics
  const stats = useMemo(() => {
    const total = devices.length;
    const defaultCredsCount = devices.filter(
      (d) => d.credentialStatus !== 'ROTATED_MTLS_VERIFIED' && !d.isQuarantined
    ).length;
    const outdatedFirmwareCount = devices.filter((d) => d.firmwareStatus !== 'UP_TO_DATE').length;
    const darknetTargetedCount = devices.filter(
      (d) => d.darknetBotnetExposure.flagged && !d.isQuarantined
    ).length;
    const quarantinedCount = devices.filter((d) => d.isQuarantined).length;
    return {
      total,
      defaultCredsCount,
      outdatedFirmwareCount,
      darknetTargetedCount,
      quarantinedCount,
    };
  }, [devices]);

  // Cross-reference discovered IoT devices against the Known IoT Vulnerability Database
  const vulnerabilityDbWithMatches = useMemo(() => {
    return KNOWN_IOT_VULNERABILITY_DB.map((vuln) => {
      const matchedDevices = devices.filter((d) => d.linkedCves.includes(vuln.cveId));
      return {
        ...vuln,
        matchedDevices,
      };
    });
  }, [devices]);

  const filteredDevices = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return devices.filter((d) => {
      if (filterMode === 'IP Camera' && d.category !== 'IP Camera') return false;
      if (filterMode === 'Sensor' && d.category !== 'Sensor') return false;
      if (filterMode === 'Industrial Controller' && d.category !== 'Industrial Controller') return false;
      if (filterMode === 'DEFAULT_CREDS' && d.credentialStatus === 'ROTATED_MTLS_VERIFIED') return false;
      if (filterMode === 'OUTDATED_FIRMWARE' && d.firmwareStatus === 'UP_TO_DATE') return false;
      if (filterMode === 'DARKNET_FLAGGED' && !d.darknetBotnetExposure.flagged) return false;
      if (!q) return true;
      return (
        d.hostname.toLowerCase().includes(q) ||
        d.vendor.toLowerCase().includes(q) ||
        d.model.toLowerCase().includes(q) ||
        d.ipAddress.toLowerCase().includes(q) ||
        d.vlan.toLowerCase().includes(q) ||
        d.linkedCves.some((c) => c.toLowerCase().includes(q))
      );
    });
  }, [devices, filterMode, searchQuery]);

  const selectedDevice = useMemo(
    () => devices.find((d) => d.id === selectedDeviceId) || filteredDevices[0] || devices[0],
    [devices, filteredDevices, selectedDeviceId]
  );

  // Simulated Local RFC 1918 Network Range Discovery & Default-Credential / CVE Cross-Reference Sweep
  const handleRunDiscoveryScan = () => {
    if (!isValidRfc1918Cidr(targetCidr)) {
      setCidrError(
        'Enter a valid private RFC 1918 local range (10.x.x.x/mask, 172.16-31.x.x/mask, or 192.168.x.x/mask).'
      );
      return;
    }
    setCidrError(null);
    setIsScanning(true);
    setScanProgressPct(18);
    setScanStageText(`Fingerprinting local subnet ${targetCidr} (ARP / mDNS / ONVIF / Modbus)...`);

    setTimeout(() => {
      setScanProgressPct(54);
      setScanStageText(
        `Evaluating default credential policies (admin/admin, admin/moxa, PCOM 1111, SNMP public)...`
      );
    }, 340);

    setTimeout(() => {
      setScanProgressPct(86);
      setScanStageText(
        `Cross-referencing firmware versions against ${KNOWN_IOT_VULNERABILITY_DB.length} known IoT CVE signatures...`
      );
    }, 700);

    setTimeout(() => {
      const nowIso = new Date().toISOString();
      let discoveredRogue: DiscoveredIotDevice | null = null;

      setDevices((prev) => {
        const updated = prev.map((d) => ({ ...d, lastScannedUtc: nowIso }));
        if (rogueDiscoverIndex < ROGUE_DISCOVERY_CANDIDATES.length) {
          const candidate = {
            ...ROGUE_DISCOVERY_CANDIDATES[rogueDiscoverIndex],
            lastScannedUtc: nowIso,
          };
          if (!updated.some((d) => d.id === candidate.id)) {
            discoveredRogue = candidate;
            return [candidate, ...updated];
          }
        }
        return updated;
      });

      setLastScanUtc(nowIso);
      setLastScannedRange(targetCidr);
      setScanProgressPct(100);
      setScanStageText('');
      setIsScanning(false);

      if (discoveredRogue) {
        const found = discoveredRogue as DiscoveredIotDevice;
        setRogueDiscoverIndex((idx) => idx + 1);
        setSelectedDeviceId(found.id);
        onAuditEvent?.(
          `Simulated local sweep of ${targetCidr} identified unmanaged ${found.category} ${found.hostname} (${found.ipAddress}) matching factory default credentials and known CVEs (${found.linkedCves.join(', ')}).`,
          `${found.hostname} (${targetCidr})`,
          'TAMPERED'
        );
        showNotice(
          `DISCOVERY ALERT (${targetCidr}): Unmanaged ${found.category} ${found.hostname} (${found.ipAddress}) flagged for factory default credentials & ${found.linkedCves.join(', ')}.`
        );
      } else {
        onAuditEvent?.(
          `Completed simulated local range audit of ${targetCidr} across ${devices.length} IoT endpoints against default credential rules and Known IoT CVE DB.`,
          `Local Range Sweep (${targetCidr})`,
          stats.defaultCredsCount > 0 ? 'TAMPERED' : 'VERIFIED'
        );
        showNotice(
          `Range sweep (${targetCidr}) complete: ${devices.length} IoT endpoints cross-referenced · ${stats.defaultCredsCount} default-credential risks · ${stats.outdatedFirmwareCount} outdated firmware.`
        );
      }
    }, 1050);
  };

  const handleRotateCredentials = (device: DiscoveredIotDevice) => {
    const nowIso = new Date().toISOString();
    setDevices((prev) =>
      prev.map((d) =>
        d.id === device.id
          ? {
              ...d,
              credentialStatus: 'ROTATED_MTLS_VERIFIED',
              defaultCredentialFinding:
                'Emergency credential rotation executed: factory password revoked, Telnet/HTTP disabled, 802.1X mTLS enforced.',
              lastScannedUtc: nowIso,
            }
          : d
      )
    );
    onAuditEvent?.(
      `Rotated factory default credentials and enforced mTLS/802.1X hardening on IoT endpoint ${device.hostname} (${device.ipAddress}).`,
      `${device.hostname} (${device.category})`,
      'VERIFIED'
    );
    showNotice(`Credentials rotated & mTLS enforced on ${device.hostname} (${device.ipAddress}).`);
  };

  const handleStageFirmwarePatch = (device: DiscoveredIotDevice) => {
    const nowIso = new Date().toISOString();
    setDevices((prev) =>
      prev.map((d) =>
        d.id === device.id
          ? {
              ...d,
              installedFirmware: d.latestVendorFirmware,
              firmwareStatus: 'UP_TO_DATE',
              firmwareDaysBehind: 0,
              linkedCves: [],
              darknetBotnetExposure: {
                ...d.darknetBotnetExposure,
                flagged: d.credentialStatus === 'DEFAULT_CREDS_EXPOSED',
              },
              lastScannedUtc: nowIso,
            }
          : d
      )
    );
    onAuditEvent?.(
      `Applied verified manufacturer firmware ${device.latestVendorFirmware} to ${device.hostname}, closing ${device.linkedCves.join(', ') || 'legacy firmware gap'}.`,
      `${device.hostname} (${device.vendor})`,
      'VERIFIED'
    );
    showNotice(`Signed firmware ${device.latestVendorFirmware} applied to ${device.hostname}.`);
  };

  const handleQuarantineDevice = (device: DiscoveredIotDevice) => {
    const nowIso = new Date().toISOString();
    setDevices((prev) =>
      prev.map((d) =>
        d.id === device.id
          ? {
              ...d,
              isQuarantined: true,
              vlan: 'VLAN 999 (IoT Quarantine)',
              lastScannedUtc: nowIso,
            }
          : d
      )
    );
    onAuditEvent?.(
      `Isolated high-risk IoT endpoint ${device.hostname} (${device.ipAddress}) to Quarantine VLAN 999 and blocked egress C2 traffic.`,
      `${device.hostname} (${device.category})`,
      'QUARANTINED'
    );
    showNotice(`${device.hostname} isolated to VLAN 999 (IoT Quarantine) with egress blocked.`);
  };

  const handleQuarantineAllExposed = () => {
    const nowIso = new Date().toISOString();
    const exposed = devices.filter(
      (d) =>
        !d.isQuarantined &&
        (d.credentialStatus === 'DEFAULT_CREDS_EXPOSED' ||
          d.firmwareStatus === 'OUTDATED_CRITICAL' ||
          d.firmwareStatus === 'EOL_UNSUPPORTED' ||
          d.darknetBotnetExposure.flagged)
    );
    if (exposed.length === 0) {
      showNotice('All high-risk IoT endpoints are already quarantined or remediated.');
      return;
    }

    const exposedIds = new Set(exposed.map((e) => e.id));
    setDevices((prev) =>
      prev.map((d) =>
        exposedIds.has(d.id)
          ? {
              ...d,
              isQuarantined: true,
              vlan: 'VLAN 999 (IoT Quarantine)',
              lastScannedUtc: nowIso,
            }
          : d
      )
    );
    onAuditEvent?.(
      `Emergency containment executed: quarantined ${exposed.length} vulnerable IoT devices (${exposed.map((e) => e.hostname).join(', ')}) to VLAN 999.`,
      `Emergency IoT Containment (${exposed.length} devices)`,
      'QUARANTINED'
    );
    showNotice(
      `Emergency containment: ${exposed.length} exposed IoT device${exposed.length > 1 ? 's' : ''} isolated to VLAN 999.`
    );
  };

  const handleExportAuditJson = () => {
    const payload = {
      generatedAtUtc: new Date().toISOString(),
      module: 'AegisCore IoT Device Discovery & Defensive Vulnerability Cross-Reference',
      lastScannedLocalRange: lastScannedRange,
      defaultCredentialPatternsEvaluated: DEFAULT_CREDENTIAL_PATTERNS.map((p) => p.patternLabel),
      summary: stats,
      devices,
      vulnerabilityDatabaseCrossReference: vulnerabilityDbWithMatches.map((v) => ({
        cveId: v.cveId,
        cvssScore: v.cvssScore,
        inCisaKev: v.inCisaKev,
        matchedHosts: v.matchedDevices.map((m) => m.hostname),
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-iot-discovery-audit-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const categoryIcon = (cat: IotDeviceCategory) => {
    if (cat === 'IP Camera') return <Camera className="w-3.5 h-3.5 text-cyan-400 shrink-0" />;
    if (cat === 'Industrial Controller') return <Cpu className="w-3.5 h-3.5 text-amber-400 shrink-0" />;
    if (cat === 'Sensor') return <Radio className="w-3.5 h-3.5 text-emerald-400 shrink-0" />;
    return <Wifi className="w-3.5 h-3.5 text-violet-400 shrink-0" />;
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <div className="text-[11px] font-mono text-slate-400">
            Simulated RFC 1918 Local Range Scanner · Default Credential Pattern Audit (admin/admin) · Known IoT CVE Database Cross-Reference
          </div>
          <h2 className="text-base font-bold text-slate-100 mt-0.5 flex items-center gap-2">
            <Radio className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>IoT Device Discovery — Local Range Audit &amp; Vulnerability Cross-Reference</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            Simulates scanning local VLAN subnets for IP cameras, clinical/building sensors, and industrial PLC controllers with factory-default credentials (such as <span className="font-mono text-slate-300">admin/admin</span>, <span className="font-mono text-slate-300">admin/moxa</span>, and <span className="font-mono text-slate-300">SNMP public</span>) and cross-references each endpoint against known IoT CVEs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleQuarantineAllExposed}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-rose-500 hover:bg-rose-400 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer"
          >
            <Ban className="w-3.5 h-3.5" />
            <span>Quarantine All Exposed</span>
          </button>

          <button
            type="button"
            onClick={handleExportAuditJson}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export Audit JSON</span>
          </button>
        </div>
      </div>

      {/* Simulated Local Network Range Scanner Bar */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs font-mono text-slate-200">
            <Network className="w-4 h-4 text-cyan-400 shrink-0" />
            <span className="font-semibold">Simulated Local Network Range Audit</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-400">RFC 1918 Safe Sandbox Mode</span>
          </div>
          <span className="text-[11px] font-mono text-slate-500">
            Last swept: <span className="text-slate-300">{lastScannedRange}</span> ({lastScanUtc.slice(11, 19)} UTC)
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-center">
          <div className="lg:col-span-5">
            <select
              aria-label="Select local subnet preset"
              value={
                LOCAL_SUBNET_PRESETS.some((p) => p.cidr === targetCidr)
                  ? targetCidr
                  : '__custom__'
              }
              onChange={(e) => {
                if (e.target.value !== '__custom__') {
                  setTargetCidr(e.target.value);
                  setCidrError(null);
                }
              }}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              {LOCAL_SUBNET_PRESETS.map((preset) => (
                <option key={preset.cidr} value={preset.cidr}>
                  {preset.label}
                </option>
              ))}
              {!LOCAL_SUBNET_PRESETS.some((p) => p.cidr === targetCidr) && (
                <option value="__custom__">Custom RFC 1918 Range ({targetCidr})</option>
              )}
            </select>
          </div>

          <div className="lg:col-span-4">
            <input
              type="text"
              aria-label="Local RFC 1918 CIDR range"
              value={targetCidr}
              onChange={(e) => {
                setTargetCidr(e.target.value);
                if (cidrError) setCidrError(null);
              }}
              placeholder="e.g. 10.42.18.0/24 or 192.168.10.0/24"
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="lg:col-span-3">
            <button
              type="button"
              disabled={isScanning}
              onClick={handleRunDiscoveryScan}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isScanning ? 'animate-spin' : ''}`} />
              <span>{isScanning ? `Sweeping ${scanProgressPct}%...` : 'Simulate Local Range Scan'}</span>
            </button>
          </div>
        </div>

        {cidrError && (
          <div className="text-xs font-mono text-rose-400">{cidrError}</div>
        )}

        {isScanning && (
          <div className="space-y-1.5 pt-1">
            <div className="flex items-center justify-between text-[11px] font-mono text-cyan-300">
              <span>{scanStageText}</span>
              <span className="tabular-nums">{scanProgressPct}%</span>
            </div>
            <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
              <div
                className="h-full bg-cyan-400 transition-all duration-300"
                style={{ width: `${scanProgressPct}%` }}
              />
            </div>
          </div>
        )}

        {/* Default Credential Audit Rule Checklist */}
        <div className="pt-2 border-t border-slate-800/80 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-mono text-slate-400">
          <span className="text-slate-300 font-semibold">Credential Audit Rules Checked:</span>
          {DEFAULT_CREDENTIAL_PATTERNS.map((pat, i) => (
            <span key={pat.id}>
              {pat.patternLabel}
              {i < DEFAULT_CREDENTIAL_PATTERNS.length - 1 ? ' ·' : ''}
            </span>
          ))}
        </div>
      </div>

      {statusBanner && (
        <div className="p-3 rounded-lg bg-slate-950 border border-amber-700/80 text-amber-200 text-xs font-mono flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
          <span>{statusBanner}</span>
        </div>
      )}

      {/* Flat Hairline KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 border border-slate-800 rounded-xl bg-slate-950 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Discovered IoT Assets</div>
          <div className="text-xl font-bold font-mono tabular-nums text-slate-100 mt-0.5">
            {stats.total}
          </div>
          <div className="text-[10px] font-mono text-slate-500">Cameras · Sensors · PLCs</div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Default Creds / Weak Auth</div>
          <div
            className={`text-xl font-bold font-mono tabular-nums mt-0.5 ${
              stats.defaultCredsCount > 0 ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            {stats.defaultCredsCount}
          </div>
          <div className="text-[10px] font-mono text-slate-500">
            {stats.defaultCredsCount > 0 ? 'admin/admin & factory PINs' : 'All hardened mTLS'}
          </div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Outdated / EOL Firmware</div>
          <div
            className={`text-xl font-bold font-mono tabular-nums mt-0.5 ${
              stats.outdatedFirmwareCount > 0 ? 'text-amber-400' : 'text-emerald-400'
            }`}
          >
            {stats.outdatedFirmwareCount}
          </div>
          <div className="text-[10px] font-mono text-slate-500">Vendor LTS drift tracked</div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Known IoT CVE Matches</div>
          <div
            className={`text-xl font-bold font-mono tabular-nums mt-0.5 ${
              vulnerabilityDbWithMatches.filter((v) => v.matchedDevices.length > 0).length > 0
                ? 'text-rose-400'
                : 'text-emerald-400'
            }`}
          >
            {vulnerabilityDbWithMatches.filter((v) => v.matchedDevices.length > 0).length} /{' '}
            {KNOWN_IOT_VULNERABILITY_DB.length}
          </div>
          <div className="text-[10px] font-mono text-slate-500">Active CVE DB cross-hits</div>
        </div>

        <div className="p-3.5 col-span-2 lg:col-span-1">
          <div className="text-[11px] text-slate-400">Quarantined (VLAN 999)</div>
          <div className="text-xl font-bold font-mono tabular-nums text-cyan-300 mt-0.5">
            {stats.quarantinedCount}
          </div>
          <div className="text-[10px] font-mono text-slate-500">
            {stats.darknetTargetedCount} active botnet watch
          </div>
        </div>
      </div>

      {/* Filter Bar & Search */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
          {(
            [
              { id: 'ALL', label: `All (${devices.length})` },
              { id: 'IP Camera', label: 'IP Cameras' },
              { id: 'Sensor', label: 'Sensors' },
              { id: 'Industrial Controller', label: 'Industrial PLCs' },
              { id: 'DEFAULT_CREDS', label: 'Default Creds' },
              { id: 'OUTDATED_FIRMWARE', label: 'Outdated FW' },
              { id: 'DARKNET_FLAGGED', label: 'Botnet / Darkweb Watch' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilterMode(tab.id)}
              className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                filterMode === tab.id
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative min-w-[220px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter hostname, IP, vendor, CVE..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Main Split: IoT Inventory Table + Selected Device Forensic & Remediation Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className="xl:col-span-8 overflow-x-auto border border-slate-800 rounded-xl bg-slate-950 font-mono text-xs">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                <th className="py-2.5 px-3">IoT Endpoint</th>
                <th className="py-2.5 px-3">Default Credential Audit</th>
                <th className="py-2.5 px-3">Firmware Posture</th>
                <th className="py-2.5 px-3">Matched IoT CVEs</th>
                <th className="py-2.5 px-3 text-right">Containment</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filteredDevices.map((dev) => {
                const isSelected = selectedDevice?.id === dev.id;
                const credBad = dev.credentialStatus !== 'ROTATED_MTLS_VERIFIED';
                const fwBad = dev.firmwareStatus !== 'UP_TO_DATE';
                return (
                  <tr
                    key={dev.id}
                    onClick={() => setSelectedDeviceId(dev.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-slate-800/80' : 'hover:bg-slate-900/70'
                    }`}
                  >
                    <td className="py-2.5 px-3">
                      <div className="flex items-center gap-1.5 font-bold text-slate-100">
                        {categoryIcon(dev.category)}
                        <span className="truncate max-w-[175px]">{dev.hostname}</span>
                      </div>
                      <div className="text-[10px] text-slate-400 mt-0.5">
                        {dev.vendor} · {dev.ipAddress} · {dev.category}
                      </div>
                    </td>

                    <td className="py-2.5 px-3 whitespace-nowrap">
                      {dev.credentialStatus === 'DEFAULT_CREDS_EXPOSED' ? (
                        <span className="inline-flex items-center gap-1 text-rose-400 font-semibold">
                          <KeyRound className="w-3 h-3 shrink-0" />
                          DEFAULT CREDS
                        </span>
                      ) : dev.credentialStatus === 'LEGACY_PROTOCOL_RISK' ? (
                        <span className="inline-flex items-center gap-1 text-amber-300 font-semibold">
                          <AlertTriangle className="w-3 h-3 shrink-0" />
                          WEAK SNMP/MQTT
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                          <Lock className="w-3 h-3 shrink-0" />
                          HARDENED mTLS
                        </span>
                      )}
                    </td>

                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <div
                        className={`font-semibold ${
                          dev.firmwareStatus === 'OUTDATED_CRITICAL' ||
                          dev.firmwareStatus === 'EOL_UNSUPPORTED'
                            ? 'text-rose-400'
                            : dev.firmwareStatus === 'OUTDATED_WARNING'
                              ? 'text-amber-300'
                              : 'text-emerald-400'
                        }`}
                      >
                        {dev.firmwareStatus === 'UP_TO_DATE'
                          ? 'UP TO DATE'
                          : dev.firmwareStatus === 'EOL_UNSUPPORTED'
                            ? 'EOL UNSUPPORTED'
                            : dev.firmwareStatus === 'OUTDATED_CRITICAL'
                              ? 'OUTDATED CRITICAL'
                              : 'OUTDATED'}
                      </div>
                      <div className="text-[10px] text-slate-400 tabular-nums">
                        {dev.installedFirmware}
                        {fwBad ? ` (${dev.firmwareDaysBehind}d behind)` : ''}
                      </div>
                    </td>

                    <td className="py-2.5 px-3 whitespace-nowrap">
                      {dev.linkedCves.length > 0 ? (
                        <span className="inline-flex items-center gap-1 text-rose-400 font-semibold">
                          <ShieldAlert className="w-3 h-3 shrink-0" />
                          {dev.linkedCves[0]}
                          {dev.linkedCves.length > 1 ? ` +${dev.linkedCves.length - 1}` : ''}
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-emerald-400">
                          <ShieldCheck className="w-3 h-3 shrink-0" />
                          0 CVEs
                        </span>
                      )}
                    </td>

                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      {dev.isQuarantined ? (
                        <span className="text-cyan-300 font-semibold">VLAN 999 ISOLATED</span>
                      ) : credBad || fwBad || dev.darknetBotnetExposure.flagged ? (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleQuarantineDevice(dev);
                          }}
                          className="px-2 py-1 rounded bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/50 text-rose-300 text-[11px] font-semibold cursor-pointer"
                        >
                          Quarantine
                        </button>
                      ) : (
                        <span className="text-emerald-400">COMPLIANT</span>
                      )}
                    </td>
                  </tr>
                );
              })}
              {filteredDevices.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-slate-400">
                    No IoT endpoints match the active filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Right 4 Cols: Selected IoT Device Forensic & Remediation Inspector */}
        {selectedDevice && (
          <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="pb-3 border-b border-slate-800 space-y-1">
              <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                <span className="text-cyan-300 font-semibold">{selectedDevice.category}</span>
                <span className="text-slate-400 tabular-nums">{selectedDevice.ipAddress}</span>
              </div>
              <h3 className="text-sm font-bold text-slate-100">{selectedDevice.hostname}</h3>
              <div className="text-[11px] font-mono text-slate-400">
                {selectedDevice.vendor} {selectedDevice.model}
              </div>
              <div className="text-[10px] font-mono text-slate-500">
                MAC {selectedDevice.macAddress} · {selectedDevice.vlan} · {selectedDevice.location}
              </div>
            </div>

            <div className="space-y-1 text-xs">
              <div className="font-mono text-[11px] text-slate-400 flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5 text-amber-400" />
                <span>Default Credential &amp; Protocol Audit</span>
              </div>
              <p
                className={`text-xs leading-relaxed ${
                  selectedDevice.credentialStatus === 'ROTATED_MTLS_VERIFIED'
                    ? 'text-emerald-300'
                    : 'text-rose-300'
                }`}
              >
                {selectedDevice.defaultCredentialFinding}
              </p>
              <div className="text-[10px] font-mono text-slate-500">
                Protocols: {selectedDevice.protocolStack}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5 text-xs font-mono pt-2 border-t border-slate-800/80">
              <div>
                <div className="text-[10px] text-slate-500">Installed Firmware</div>
                <div
                  className={`mt-0.5 font-semibold ${
                    selectedDevice.firmwareStatus === 'UP_TO_DATE' ? 'text-emerald-400' : 'text-amber-300'
                  }`}
                >
                  {selectedDevice.installedFirmware}
                </div>
              </div>
              <div>
                <div className="text-[10px] text-slate-500">Latest Vendor LTS</div>
                <div className="mt-0.5 text-cyan-300 font-semibold">
                  {selectedDevice.latestVendorFirmware}
                </div>
              </div>
            </div>

            {selectedDevice.linkedCves.length > 0 && (
              <div className="pt-2 border-t border-slate-800/80 space-y-1">
                <div className="text-[10px] font-mono text-slate-500">Cross-Referenced IoT CVEs</div>
                <div className="text-xs font-mono text-rose-400 font-semibold">
                  {selectedDevice.linkedCves.join(' · ')}
                </div>
              </div>
            )}

            <div className="pt-2 border-t border-slate-800/80 space-y-1">
              <div className="text-[11px] font-mono text-slate-400 flex items-center justify-between gap-2">
                <span>Clearnet Darkweb / Botnet Watch</span>
                <span className="text-[10px] text-slate-500">
                  {selectedDevice.darknetBotnetExposure.sourceIntel}
                </span>
              </div>
              <div
                className={`text-xs font-semibold font-mono ${
                  selectedDevice.darknetBotnetExposure.flagged ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {selectedDevice.darknetBotnetExposure.threatFamily}
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                {selectedDevice.darknetBotnetExposure.detail}
              </p>
            </div>

            <div className="pt-3 border-t border-slate-800 flex flex-col gap-2">
              {selectedDevice.credentialStatus !== 'ROTATED_MTLS_VERIFIED' && (
                <button
                  type="button"
                  onClick={() => handleRotateCredentials(selectedDevice)}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold transition-colors cursor-pointer"
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  <span>Rotate Default Creds &amp; Enforce mTLS</span>
                </button>
              )}

              {selectedDevice.firmwareStatus !== 'UP_TO_DATE' && (
                <button
                  type="button"
                  onClick={() => handleStageFirmwarePatch(selectedDevice)}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold transition-colors cursor-pointer"
                >
                  <Wrench className="w-3.5 h-3.5" />
                  <span>Apply Signed Firmware ({selectedDevice.latestVendorFirmware})</span>
                </button>
              )}

              {!selectedDevice.isQuarantined ? (
                <button
                  type="button"
                  onClick={() => handleQuarantineDevice(selectedDevice)}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-rose-950/70 border border-rose-700/70 text-rose-300 text-xs font-semibold transition-colors cursor-pointer"
                >
                  <Ban className="w-3.5 h-3.5" />
                  <span>Quarantine Device to VLAN 999</span>
                </button>
              ) : (
                <div className="p-2.5 rounded-lg bg-slate-900 border border-cyan-800/70 text-cyan-300 text-xs font-mono flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0" />
                  <span>Isolated in VLAN 999 · Egress Blocked</span>
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Known IoT Vulnerability Database Cross-Reference Table */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2.5 border-b border-slate-800">
          <div className="flex items-center gap-2 text-xs font-bold text-slate-100">
            <Database className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Known IoT Vulnerability Database Cross-Reference ({KNOWN_IOT_VULNERABILITY_DB.length} Signatures)</span>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            Live Fleet Match Against Discovered Local Devices
          </span>
        </div>

        <div className="overflow-x-auto font-mono text-xs">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                <th className="py-2 pr-3">CVE ID</th>
                <th className="py-2 px-3">Device Class &amp; Advisory</th>
                <th className="py-2 px-3">CVSS</th>
                <th className="py-2 px-3">Default Cred Vector</th>
                <th className="py-2 pl-3 text-right">Matched Local Hosts</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {vulnerabilityDbWithMatches.map((vuln) => (
                <tr key={vuln.cveId} className="hover:bg-slate-900/50">
                  <td className="py-2.5 pr-3 whitespace-nowrap">
                    <div className="font-bold text-slate-100">{vuln.cveId}</div>
                    <div className="text-[10px] text-slate-500">
                      {vuln.inCisaKev ? 'CISA KEV Listed' : 'NIST NVD'}
                    </div>
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="text-cyan-300 font-semibold">{vuln.vendorAndClass}</div>
                    <div className="text-[11px] text-slate-300 font-sans">{vuln.title}</div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap tabular-nums">
                    <span
                      className={`font-bold ${
                        vuln.cvssScore >= 9.0 ? 'text-rose-400' : 'text-amber-300'
                      }`}
                    >
                      {vuln.cvssScore.toFixed(1)}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span
                      className={
                        vuln.involvesDefaultCreds ? 'text-rose-400 font-semibold' : 'text-slate-400'
                      }
                    >
                      {vuln.involvesDefaultCreds ? 'YES (Factory Auth)' : 'Firmware RCE'}
                    </span>
                  </td>
                  <td className="py-2.5 pl-3 text-right whitespace-nowrap tabular-nums">
                    {vuln.matchedDevices.length > 0 ? (
                      <span className="text-rose-400 font-bold">
                        {vuln.matchedDevices.length} host{vuln.matchedDevices.length > 1 ? 's' : ''} (
                        {vuln.matchedDevices.map((m) => m.hostname).join(', ')})
                      </span>
                    ) : (
                      <span className="text-emerald-400">0 exposed</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="text-[11px] font-mono text-slate-500">
        Safe Simulation Boundary: Local subnet sweeps and default-credential policy checks run entirely as defensive inventory simulations without sending active login brute-force traffic onto external networks.
      </div>
    </section>
  );
};
