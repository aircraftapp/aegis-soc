import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Pause,
  Play,
  Radio,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';

export type ScadaProtocol = 'Modbus/TCP' | 'IEC-104' | 'S7comm' | 'DNP3' | 'OPC-UA';
export type AnomalySeverity = 'critical' | 'high' | 'medium';

export interface NozomiScadaAnomaly {
  id: string;
  timestampUtc: string;
  guardianSensor: string;
  protocol: ScadaProtocol;
  functionCode: string;
  severity: AnomalySeverity;
  riskScore: number;
  srcIp: string;
  srcAsset: string;
  dstIp: string;
  dstAsset: string;
  purdueTransition: string;
  mitreIcsId: string;
  mitreIcsName: string;
  summary: string;
  registerPayload: string;
  rawFrameHex: string;
  recommendedCli: string;
  status: 'ACTIVE_ALERT' | 'DIODE_BLOCKED' | 'ACKNOWLEDGED';
}

interface NozomiGuardianTelemetryPanelProps {
  onEnforceDiodeBlock?: (anomaly: NozomiScadaAnomaly) => void;
}

const INITIAL_NOZOMI_ANOMALIES: NozomiScadaAnomaly[] = [
  {
    id: 'NZM-OT-9041',
    timestampUtc: '09:42:18 UTC',
    guardianSensor: 'nozomi-grd-substation-01',
    protocol: 'Modbus/TCP',
    functionCode: 'FC05 · Write Single Coil',
    severity: 'critical',
    riskScore: 96,
    srcIp: '10.240.12.88',
    srcAsset: 'eng-workstation-04 (Contractor)',
    dstIp: '10.240.12.14',
    dstAsset: 'Siemens S7-1500 · Reactor PLC-02',
    purdueTransition: 'Level 3 -> Level 2',
    mitreIcsId: 'T0855',
    mitreIcsName: 'Unauthorized Command Message',
    summary:
      'Unscheduled Modbus/TCP FC05 coil force targeting safety relief valve register 0x0068 outside maintenance window.',
    registerPayload: 'UnitID=0x01 · Func=0x05 · CoilAddr=104 (0x0068) · Value=0xFF00 (FORCE_ON)',
    rawFrameHex: '00 1A 00 00 00 06 01 05 00 68 FF 00',
    recommendedCli:
      'tofino-cli acl add --zone purdue-l2 --proto modbus-tcp --deny-fc 5,6,15,16 --src 10.240.12.88/32 --dst 10.240.12.14/32',
    status: 'DIODE_BLOCKED',
  },
  {
    id: 'NZM-OT-9038',
    timestampUtc: '09:39:04 UTC',
    guardianSensor: 'nozomi-grd-grid-eu02',
    protocol: 'IEC-104',
    functionCode: 'ASDU Type 45 · Single Command',
    severity: 'critical',
    riskScore: 93,
    srcIp: '10.240.18.42',
    srcAsset: 'scada-hmi-relay02',
    dstIp: '10.240.18.105',
    dstAsset: 'ABB RTU560 · HV Breaker Bay-07',
    purdueTransition: 'Level 2 -> Level 1',
    mitreIcsId: 'T0831',
    mitreIcsName: 'Manipulation of Control',
    summary:
      'Rapid burst of 14 IEC 60870-5-104 ASDU Type 45 breaker trip commands with anomalous IOA sequence delta (Industroyer2 signature).',
    registerPayload: 'APCI=0x68 · TypeID=45 (C_SC_NA_1) · COT=0x06 (Activation) · IOA=0x001B44 · SCO=0x00 (OPEN)',
    rawFrameHex: '68 0E 12 00 08 00 2D 01 06 00 01 00 44 1B 00 00',
    recommendedCli:
      'nft add rule inet ot_diode forward ip saddr 10.240.18.42 tcp dport 2404 counter drop comment "Nozomi-NZM-OT-9038"',
    status: 'ACTIVE_ALERT',
  },
  {
    id: 'NZM-OT-9033',
    timestampUtc: '09:31:47 UTC',
    guardianSensor: 'nozomi-grd-turbine-03',
    protocol: 'S7comm',
    functionCode: '0x29 · PLC STOP Execution',
    severity: 'high',
    riskScore: 88,
    srcIp: '10.240.15.61',
    srcAsset: 'tia-portal-jump01',
    dstIp: '10.240.15.22',
    dstAsset: 'Siemens S7-1200 · Turbine Gov-04',
    purdueTransition: 'Level 3 -> Level 2',
    mitreIcsId: 'T0816',
    mitreIcsName: 'Device Restart/Shutdown',
    summary:
      'Unauthenticated S7comm CPU STOP request dispatched over TCP/102 without prior session challenge verification.',
    registerPayload: 'TPKT=0x03 · COTP=0x02 · ROSCTR=0x01 (Job) · Function=0x29 (PLC_STOP) · Module="P_PROGRAM"',
    rawFrameHex: '03 00 00 21 02 F0 80 32 01 00 00 05 00 00 10 00 00 29 00 00 00 00 00 09 50 5F 50 52 4F 47 52 41 4D',
    recommendedCli:
      'pfctl -t ot_quarantine -T add 10.240.15.61 && pfctl -k 10.240.15.61',
    status: 'ACTIVE_ALERT',
  },
  {
    id: 'NZM-OT-9027',
    timestampUtc: '09:24:11 UTC',
    guardianSensor: 'nozomi-grd-water-04',
    protocol: 'DNP3',
    functionCode: 'FC13 · Cold Restart Outstation',
    severity: 'high',
    riskScore: 84,
    srcIp: '10.240.21.19',
    srcAsset: 'historian-sync-bridge',
    dstIp: '10.240.21.112',
    dstAsset: 'SEL-3530 RTAC · Pump Station-09',
    purdueTransition: 'Level 3 -> Level 1',
    mitreIcsId: 'T0806',
    mitreIcsName: 'Brute Force I/O / Outstation Reset',
    summary:
      'Unexpected DNP3 Application Layer FC13 Cold Restart frame emitted by read-only Historian collector.',
    registerPayload: 'Start=0x0564 · Ctrl=0xC4 · Dst=0x000A · Src=0x0001 · AppFunc=0x0D (COLD_RESTART)',
    rawFrameHex: '05 64 08 C4 0A 00 01 00 9B 22 C0 C1 0D 4E 8A',
    recommendedCli:
      'tofino-cli acl add --zone purdue-l1 --proto dnp3 --deny-fc 13,14,18 --src 10.240.21.19/32',
    status: 'ACTIVE_ALERT',
  },
  {
    id: 'NZM-OT-9019',
    timestampUtc: '09:16:52 UTC',
    guardianSensor: 'nozomi-grd-substation-01',
    protocol: 'OPC-UA',
    functionCode: 'WriteRequest · SecurityPolicy#None',
    severity: 'medium',
    riskScore: 67,
    srcIp: '10.240.12.73',
    srcAsset: 'mes-analytics-collector',
    dstIp: '10.240.12.30',
    dstAsset: 'Kepware OPC-UA Server · L3 DMZ',
    purdueTransition: 'Level 3.5 -> Level 3',
    mitreIcsId: 'T0836',
    mitreIcsName: 'Modify Parameter',
    summary:
      'Downgraded OPC-UA session attempted unsigned setpoint tag modification on ns=2;s=CoolantFlow.TargetRate.',
    registerPayload: 'MsgType=MSG · Policy=None · NodeId="ns=2;s=CoolantFlow.TargetRate" · NewValue=185.0 (Baseline 92.0)',
    rawFrameHex: '4D 53 47 46 6C 00 00 00 01 00 00 00 02 00 00 00 01 00 A1 02',
    recommendedCli:
      'opcua-policy enforce --endpoint 10.240.12.30:4840 --min-security Basic256Sha256 --mode SignAndEncrypt',
    status: 'ACKNOWLEDGED',
  },
];

const SIMULATED_ANOMALY_POOL: Omit<NozomiScadaAnomaly, 'id' | 'timestampUtc' | 'status'>[] = [
  {
    guardianSensor: 'nozomi-grd-substation-01',
    protocol: 'Modbus/TCP',
    functionCode: 'FC16 · Write Multiple Registers',
    severity: 'critical',
    riskScore: 95,
    srcIp: '10.240.12.94',
    srcAsset: 'unknown-rogue-laptop-vlan42',
    dstIp: '10.240.12.18',
    dstAsset: 'Schneider Modicon M580 · PLC-05',
    purdueTransition: 'Level 3 -> Level 2',
    mitreIcsId: 'T0836',
    mitreIcsName: 'Modify Parameter',
    summary:
      'Unrecognized MAC address issued Modbus FC16 bulk holding-register overwrite targeting centrifuge RPM thresholds.',
    registerPayload: 'UnitID=0x01 · Func=0x10 · StartAddr=40120 · Qty=0x0008 · Payload=0x2710 (10000 RPM)',
    rawFrameHex: '00 42 00 00 00 17 01 10 00 78 00 08 10 27 10 27 10',
    recommendedCli:
      'tofino-cli acl add --zone purdue-l2 --proto modbus-tcp --deny-src 10.240.12.94/32 --log-priority crit',
  },
  {
    guardianSensor: 'nozomi-grd-grid-eu02',
    protocol: 'S7comm',
    functionCode: '0x1A · Download Block (OB1)',
    severity: 'critical',
    riskScore: 94,
    srcIp: '10.240.15.77',
    srcAsset: 'vendor-vpn-gateway-02',
    dstIp: '10.240.15.25',
    dstAsset: 'Siemens S7-1500 · Safety SIS-01',
    purdueTransition: 'Level 4 -> Level 2',
    mitreIcsId: 'T0843',
    mitreIcsName: 'Program Download',
    summary:
      'Unauthorized S7comm OB1 logic block download attempted outside signed ML-DSA-65 firmware maintenance window.',
    registerPayload: 'ROSCTR=0x01 · Function=0x1A (Request Download) · BlockType=OB · BlockNum=00001 · Size=4096B',
    rawFrameHex: '03 00 00 29 02 F0 80 32 01 00 00 0E 00 00 18 00 00 1A 00 01 00 00 00 09 5F 30 38 30 30 30 30 31',
    recommendedCli:
      'pfctl -t ot_quarantine -T add 10.240.15.77 && tofino-cli diode-lock --asset 10.240.15.25',
  },
  {
    guardianSensor: 'nozomi-grd-water-04',
    protocol: 'IEC-104',
    functionCode: 'ASDU Type 100 · Interrogation Flood',
    severity: 'high',
    riskScore: 86,
    srcIp: '10.240.18.64',
    srcAsset: 'compromised-scada-poller',
    dstIp: '10.240.18.109',
    dstAsset: 'GE UR-C60 · Protection Relay-03',
    purdueTransition: 'Level 2 -> Level 1',
    mitreIcsId: 'T0801',
    mitreIcsName: 'Monitor Process State / Flood',
    summary:
      'General Interrogation (C_IC_NA_1) rate jumped 41x above 30-day behavioral baseline, saturating RTU serial buffer.',
    registerPayload: 'TypeID=100 (C_IC_NA_1) · COT=0x06 · QOI=20 (Station Interrogation) · Rate=290 req/sec',
    rawFrameHex: '68 0E 48 00 1C 00 64 01 06 00 01 00 00 00 00 14',
    recommendedCli:
      'nft add rule inet ot_diode forward ip saddr 10.240.18.64 tcp dport 2404 limit rate over 10/second drop',
  },
  {
    guardianSensor: 'nozomi-grd-turbine-03',
    protocol: 'DNP3',
    functionCode: 'FC05 · Direct Operate Analog Out',
    severity: 'high',
    riskScore: 89,
    srcIp: '10.240.21.45',
    srcAsset: 'ot-patch-server-02',
    dstIp: '10.240.21.118',
    dstAsset: 'Schweitzer SEL-2411 · Substation IED',
    purdueTransition: 'Level 3 -> Level 1',
    mitreIcsId: 'T0855',
    mitreIcsName: 'Unauthorized Command Message',
    summary:
      'Direct Operate (FC05) bypassed Select-Before-Operate (SBO) safety interlock on transformer tap changer.',
    registerPayload: 'AppFunc=0x05 (DIRECT_OPERATE) · Group=41 · Var=02 · Index=0x03 · RawVal=0x04B0',
    rawFrameHex: '05 64 11 C4 0C 00 02 00 1A 9E C0 C4 05 29 02 17 01 03 B0 04 00',
    recommendedCli:
      'tofino-cli acl add --zone purdue-l1 --proto dnp3 --require-sbo --src 10.240.21.45/32',
  },
];

const PROTOCOLS: Array<'ALL' | ScadaProtocol> = [
  'ALL',
  'Modbus/TCP',
  'IEC-104',
  'S7comm',
  'DNP3',
  'OPC-UA',
];

export const NozomiGuardianTelemetryPanel: React.FC<NozomiGuardianTelemetryPanelProps> = ({
  onEnforceDiodeBlock,
}) => {
  const [anomalies, setAnomalies] = useState<NozomiScadaAnomaly[]>(INITIAL_NOZOMI_ANOMALIES);
  const [isStreaming, setIsStreaming] = useState<boolean>(true);
  const [selectedProtocol, setSelectedProtocol] = useState<'ALL' | ScadaProtocol>('ALL');
  const [selectedSeverity, setSelectedSeverity] = useState<'ALL' | AnomalySeverity>('ALL');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [expandedId, setExpandedId] = useState<string | null>(INITIAL_NOZOMI_ANOMALIES[0].id);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [poolIdx, setPoolIdx] = useState<number>(0);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [packetsInspected, setPacketsInspected] = useState<number>(148920);

  const ingestNextScadaAnomaly = (manual = false) => {
    const template = SIMULATED_ANOMALY_POOL[poolIdx % SIMULATED_ANOMALY_POOL.length];
    const nextNum = 9042 + poolIdx;
    const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
    const created: NozomiScadaAnomaly = {
      ...template,
      id: `NZM-OT-${nextNum}`,
      timestampUtc: nowUtc,
      status: 'ACTIVE_ALERT',
    };

    setAnomalies((prev) => [created, ...prev].slice(0, 24));
    setPoolIdx((idx) => idx + 1);
    setPacketsInspected((count) => count + Math.floor(420 + Math.random() * 680));

    if (manual) {
      setExpandedId(created.id);
      setActionNotice(
        `Nozomi Guardian sensor ${created.guardianSensor} flagged ${created.protocol} (${created.functionCode}) from ${created.srcIp}.`
      );
      setTimeout(() => setActionNotice(null), 4000);
    }
  };

  useEffect(() => {
    if (!isStreaming) return;
    const timer = setInterval(() => {
      setPacketsInspected((count) => count + Math.floor(180 + Math.random() * 340));
    }, 3000);
    return () => clearInterval(timer);
  }, [isStreaming]);

  const filteredAnomalies = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return anomalies.filter((item) => {
      const matchesProto = selectedProtocol === 'ALL' || item.protocol === selectedProtocol;
      const matchesSev = selectedSeverity === 'ALL' || item.severity === selectedSeverity;
      const matchesQuery =
        !q ||
        item.id.toLowerCase().includes(q) ||
        item.protocol.toLowerCase().includes(q) ||
        item.functionCode.toLowerCase().includes(q) ||
        item.srcIp.toLowerCase().includes(q) ||
        item.srcAsset.toLowerCase().includes(q) ||
        item.dstIp.toLowerCase().includes(q) ||
        item.dstAsset.toLowerCase().includes(q) ||
        item.mitreIcsId.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q);
      return matchesProto && matchesSev && matchesQuery;
    });
  }, [anomalies, selectedProtocol, selectedSeverity, searchTerm]);

  const metrics = useMemo(() => {
    const activeAlerts = anomalies.filter((a) => a.status === 'ACTIVE_ALERT').length;
    const criticalActive = anomalies.filter(
      (a) => a.severity === 'critical' && a.status === 'ACTIVE_ALERT'
    ).length;
    const blockedCount = anomalies.filter((a) => a.status === 'DIODE_BLOCKED').length;
    return { activeAlerts, criticalActive, blockedCount };
  }, [anomalies]);

  const handleBlockAnomaly = (anomaly: NozomiScadaAnomaly) => {
    setAnomalies((prev) =>
      prev.map((a) => (a.id === anomaly.id ? { ...a, status: 'DIODE_BLOCKED' } : a))
    );
    onEnforceDiodeBlock?.(anomaly);
    setActionNotice(
      `Enforced optical diode & perimeter drop for ${anomaly.srcIp} (${anomaly.protocol} ${anomaly.functionCode}).`
    );
    setTimeout(() => setActionNotice(null), 4000);
  };

  const handleAcknowledge = (anomaly: NozomiScadaAnomaly) => {
    setAnomalies((prev) =>
      prev.map((a) => (a.id === anomaly.id ? { ...a, status: 'ACKNOWLEDGED' } : a))
    );
  };

  const handleCopyCli = (id: string, cmd: string) => {
    navigator.clipboard?.writeText(cmd).catch(() => undefined);
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
      {/* Header Row */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-emerald-400 font-semibold">Nozomi Networks Guardian</span>
            <span aria-hidden="true">·</span>
            <span>Passive OT/ICS SPAN Tap Telemetry</span>
            <span aria-hidden="true">·</span>
            <span>Purdue Levels 1–3 DPI</span>
            <span aria-hidden="true">·</span>
            <span className={isStreaming ? 'text-cyan-300' : 'text-amber-300'}>
              {isStreaming ? 'Live Feed Connected' : 'Feed Paused'}
            </span>
          </div>

          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <Radio className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>Nozomi Networks Guardian — Real-Time SCADA Protocol Anomaly Feed</span>
          </h2>

          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Deep-packet behavioral inspection across Modbus/TCP, IEC 60870-5-104, Siemens S7comm, DNP3, and OPC-UA. Anomalous function codes and Purdue boundary violations can be dropped at the optical diode in one click.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setIsStreaming((prev) => !prev)}
            className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono font-semibold text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
          >
            {isStreaming ? (
              <Pause className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            ) : (
              <Play className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            )}
            <span>{isStreaming ? 'Pause Stream' : 'Resume Stream'}</span>
          </button>

          <button
            type="button"
            onClick={() => ingestNextScadaAnomaly(true)}
            className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
          >
            <Zap className="w-3.5 h-3.5 shrink-0" />
            <span>Ingest SCADA Anomaly</span>
          </button>
        </div>
      </div>

      {/* Inline Action Notice */}
      {actionNotice && (
        <div className="px-3.5 py-2.5 rounded-lg bg-emerald-950/60 border border-emerald-800 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{actionNotice}</span>
        </div>
      )}

      {/* Flat Telemetry Summary Strip (hairline dividers, tabular figures) */}
      <div className="grid grid-cols-2 lg:grid-cols-5 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 bg-slate-950 border border-slate-800 rounded-lg font-mono">
        <div className="px-4 py-3">
          <div className="text-[11px] text-slate-400">Guardian Sensors</div>
          <div className="text-lg font-bold text-emerald-400 tabular-nums mt-0.5">4 / 4</div>
          <div className="text-[10px] text-slate-500">Substation · Grid · Water · Turbine</div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[11px] text-slate-400">Active SCADA Alerts</div>
          <div
            className={`text-lg font-bold tabular-nums mt-0.5 ${
              metrics.criticalActive > 0 ? 'text-rose-400' : 'text-amber-300'
            }`}
          >
            {metrics.activeAlerts}
          </div>
          <div className="text-[10px] text-slate-500 tabular-nums">
            {metrics.criticalActive} critical unblocked
          </div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[11px] text-slate-400">Diode-Blocked Violations</div>
          <div className="text-lg font-bold text-cyan-300 tabular-nums mt-0.5">
            {metrics.blockedCount}
          </div>
          <div className="text-[10px] text-slate-500">Zero L1/L2 interlock trips</div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[11px] text-slate-400">OT Frames Inspected</div>
          <div className="text-lg font-bold text-slate-100 tabular-nums mt-0.5">
            {packetsInspected.toLocaleString()}
          </div>
          <div className="text-[10px] text-slate-500">DPI latency 0.42 ms avg</div>
        </div>
        <div className="px-4 py-3 col-span-2 lg:col-span-1">
          <div className="text-[11px] text-slate-400">Monitored PLCs &amp; RTUs</div>
          <div className="text-lg font-bold text-slate-100 tabular-nums mt-0.5">128</div>
          <div className="text-[10px] text-slate-500">IEC 62443-3-3 baseline active</div>
        </div>
      </div>

      {/* Filter & Search Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        {/* Protocol Segmented Filter */}
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs">
          {PROTOCOLS.map((proto) => {
            const active = selectedProtocol === proto;
            return (
              <button
                key={proto}
                type="button"
                onClick={() => setSelectedProtocol(proto)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {proto === 'ALL' ? `All Protocols (${anomalies.length})` : proto}
              </button>
            );
          })}
        </div>

        {/* Severity Filter + Search */}
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter SCADA anomalies by severity"
            value={selectedSeverity}
            onChange={(e) => setSelectedSeverity(e.target.value as 'ALL' | AnomalySeverity)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500 cursor-pointer"
          >
            <option value="ALL">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
          </select>

          <div className="relative min-w-[220px] flex-1 sm:flex-initial">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search PLC, IP, function code, T0855..."
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs font-mono text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>
        </div>
      </div>

      {/* Industrial SCADA Anomaly Feed Table */}
      <div className="border border-slate-800 rounded-lg overflow-hidden bg-slate-950">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/90 border-b border-slate-800 text-slate-400 font-mono">
              <tr>
                <th className="py-2.5 px-3.5">Timestamp / ID</th>
                <th className="py-2.5 px-3.5">Protocol &amp; Function Code</th>
                <th className="py-2.5 px-3.5">Source -&gt; Target OT Asset</th>
                <th className="py-2.5 px-3.5">MITRE ICS / Score</th>
                <th className="py-2.5 px-3.5">Enforcement State</th>
                <th className="py-2.5 px-3.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 font-mono">
              {filteredAnomalies.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 px-4 text-center font-sans">
                    <div className="text-sm font-semibold text-slate-200">
                      No industrial SCADA anomalies match the active filters
                    </div>
                    <p className="text-xs text-slate-400 mt-1">
                      Reset protocol or severity filters, or ingest a simulated SCADA anomaly to verify Guardian detection.
                    </p>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedProtocol('ALL');
                        setSelectedSeverity('ALL');
                        setSearchTerm('');
                      }}
                      className="mt-3 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-cyan-300 cursor-pointer"
                    >
                      Reset Filters
                    </button>
                  </td>
                </tr>
              ) : (
                filteredAnomalies.map((item) => {
                  const isExpanded = expandedId === item.id;
                  const sevTextClass =
                    item.severity === 'critical'
                      ? 'text-rose-400'
                      : item.severity === 'high'
                        ? 'text-amber-300'
                        : 'text-sky-300';

                  return (
                    <React.Fragment key={item.id}>
                      <tr className="hover:bg-slate-900/60 transition-colors">
                        <td className="py-3 px-3.5 align-top whitespace-nowrap">
                          <div className="text-slate-100 font-semibold tabular-nums">
                            {item.timestampUtc}
                          </div>
                          <div className="text-[11px] text-slate-400 mt-0.5">
                            {item.id} · {item.guardianSensor}
                          </div>
                        </td>

                        <td className="py-3 px-3.5 align-top">
                          <div className="text-cyan-300 font-semibold">{item.protocol}</div>
                          <div className="text-[11px] text-slate-300 mt-0.5">
                            {item.functionCode}
                          </div>
                          <div className="text-[10px] text-slate-500 mt-0.5">
                            {item.purdueTransition}
                          </div>
                        </td>

                        <td className="py-3 px-3.5 align-top">
                          <div className="text-slate-200 tabular-nums">
                            {item.srcIp}{' '}
                            <span className="text-slate-500">({item.srcAsset})</span>
                          </div>
                          <div className="text-[11px] text-slate-400 tabular-nums mt-0.5">
                            Target: <span className="text-slate-200">{item.dstIp}</span> ·{' '}
                            {item.dstAsset}
                          </div>
                        </td>

                        <td className="py-3 px-3.5 align-top whitespace-nowrap">
                          <div className={`font-semibold uppercase ${sevTextClass}`}>
                            {item.severity} · {item.riskScore}/100
                          </div>
                          <div className="text-[11px] text-slate-400 mt-0.5">
                            {item.mitreIcsId} · {item.mitreIcsName}
                          </div>
                        </td>

                        <td className="py-3 px-3.5 align-top whitespace-nowrap">
                          {item.status === 'DIODE_BLOCKED' ? (
                            <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                              <span>Diode Blocked</span>
                            </span>
                          ) : item.status === 'ACKNOWLEDGED' ? (
                            <span className="inline-flex items-center gap-1 text-slate-400">
                              <Activity className="w-3.5 h-3.5 shrink-0" />
                              <span>Acknowledged</span>
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-rose-400 font-semibold">
                              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                              <span>Active Alert</span>
                            </span>
                          )}
                        </td>

                        <td className="py-3 px-3.5 align-top text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() =>
                                setExpandedId((prev) => (prev === item.id ? null : item.id))
                              }
                              className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-200 inline-flex items-center gap-1 transition-colors cursor-pointer"
                            >
                              <span>Inspect</span>
                              {isExpanded ? (
                                <ChevronUp className="w-3 h-3" />
                              ) : (
                                <ChevronDown className="w-3 h-3" />
                              )}
                            </button>

                            {item.status !== 'DIODE_BLOCKED' && (
                              <button
                                type="button"
                                onClick={() => handleBlockAnomaly(item)}
                                className="px-2.5 py-1 rounded bg-rose-950/70 hover:bg-rose-900 border border-rose-800 text-[11px] font-semibold text-rose-200 inline-flex items-center gap-1 transition-colors cursor-pointer"
                              >
                                <ShieldAlert className="w-3 h-3 text-rose-400" />
                                <span>Block at Diode</span>
                              </button>
                            )}

                            {item.status === 'ACTIVE_ALERT' && (
                              <button
                                type="button"
                                onClick={() => handleAcknowledge(item)}
                                className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[11px] text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
                              >
                                Ack
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>

                      {isExpanded && (
                        <tr className="bg-slate-900/50">
                          <td colSpan={6} className="px-4 py-3.5">
                            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 text-xs">
                              <div className="lg:col-span-7 space-y-2">
                                <div className="font-sans text-slate-200 leading-relaxed">
                                  {item.summary}
                                </div>
                                <div className="text-[11px] text-slate-400">
                                  Parsed OT Payload:{' '}
                                  <span className="text-cyan-300">{item.registerPayload}</span>
                                </div>
                                <div className="text-[11px] text-slate-400">
                                  Wire Frame (Hex):{' '}
                                  <span className="text-amber-300 tracking-wide">
                                    {item.rawFrameHex}
                                  </span>
                                </div>
                              </div>

                              <div className="lg:col-span-5 space-y-1.5">
                                <div className="flex items-center justify-between text-[11px] text-slate-400">
                                  <span className="inline-flex items-center gap-1">
                                    <Terminal className="w-3.5 h-3.5 text-emerald-400" />
                                    <span>Enforceable Diode / Firewall Rule</span>
                                  </span>
                                  <button
                                    type="button"
                                    onClick={() => handleCopyCli(item.id, item.recommendedCli)}
                                    className="inline-flex items-center gap-1 text-cyan-300 hover:text-cyan-200 cursor-pointer"
                                  >
                                    {copiedId === item.id ? (
                                      <>
                                        <Check className="w-3 h-3 text-emerald-400" />
                                        <span className="text-emerald-400">Copied</span>
                                      </>
                                    ) : (
                                      <>
                                        <Copy className="w-3 h-3" />
                                        <span>Copy CLI</span>
                                      </>
                                    )}
                                  </button>
                                </div>
                                <pre className="p-2.5 rounded bg-slate-950 border border-slate-800 text-[11px] text-emerald-300 overflow-x-auto whitespace-pre-wrap break-all">
                                  $ {item.recommendedCli}
                                </pre>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
};
