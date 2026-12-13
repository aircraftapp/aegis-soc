import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Lock,
  Play,
  RefreshCw,
  Server,
  ShieldCheck,
  Square,
} from 'lucide-react';
import { TelemetryEvent } from '../types/security';
import { useI18n } from '../i18n/translations';

export interface SiemDispatchReceiptSummary {
  dispatchId: string;
  dispatchedAtUtc: string;
  siemId: string;
  siemName: string;
  category: 'commercial' | 'open_source';
  format: string;
  transport: string;
  eventCount: number;
  payloadBytes: number;
  sha256Digest: string;
  mode: 'LIVE_CREDENTIAL_READY' | 'SCHEMA_VERIFIED_SANDBOX';
}

interface QRadarCheckResult {
  step: string;
  status: 'PASS' | 'WARN' | 'FAIL';
  detail: string;
  latencyMs: number;
}

interface QRadarLeefConfigPanelProps {
  telemetryEvents: TelemetryEvent[];
  secretConfigured: boolean;
  onReceiptCreated?: (receipt: SiemDispatchReceiptSummary) => void;
}

const FACILITY_CODES: Record<string, number> = {
  LOCAL0: 16,
  LOCAL1: 17,
  LOCAL2: 18,
  LOCAL3: 19,
  LOCAL4: 20,
  LOCAL5: 21,
  LOCAL6: 22,
  LOCAL7: 23,
};

export const QRadarLeefConfigPanel: React.FC<QRadarLeefConfigPanelProps> = ({
  telemetryEvents,
  secretConfigured,
  onReceiptCreated,
}) => {
  const { t } = useI18n();
  const sf = t.siemForwarding;

  const [host, setHost] = useState('qradar-ep01.soc.internal');
  const [port, setPort] = useState<number>(6514);
  const [protocol, setProtocol] = useState<
    'Syslog RFC 5425 (TLS 1.3 mTLS)' | 'Syslog RFC 5424 (TCP)' | 'Syslog UDP 514'
  >('Syslog RFC 5425 (TLS 1.3 mTLS)');
  const [leefVersion, setLeefVersion] = useState<'2.0' | '1.0'>('2.0');
  const [delimiterHex, setDelimiterHex] = useState<'0x09' | '0x7C'>('0x09');
  const [facility, setFacility] = useState<string>('LOCAL4');
  const [logSourceId, setLogSourceId] = useState<string>('AegisCore-XDR-Primary');
  const [syslogFormat, setSyslogFormat] = useState<'RFC5424' | 'RFC3164'>('RFC5424');
  const [minSeverity, setMinSeverity] = useState<'all' | 'medium' | 'high' | 'critical'>('all');

  // TLS 1.3 & Mutual Certificate Authentication (mTLS) Controls
  const [tlsVersion, setTlsVersion] = useState<'TLS 1.3 (RFC 8446)' | 'TLS 1.2 (FIPS 140-3)'>(
    'TLS 1.3 (RFC 8446)'
  );
  const [cipherSuite, setCipherSuite] = useState<
    | 'TLS_AES_256_GCM_SHA384'
    | 'TLS_CHACHA20_POLY1305_SHA256'
    | 'TLS_AES_128_GCM_SHA256'
    | 'ECDHE-ECDSA-AES256-GCM-SHA384'
  >('TLS_AES_256_GCM_SHA384');
  const [enforceMtls, setEnforceMtls] = useState<boolean>(true);
  const [ocspStapling, setOcspStapling] = useState<boolean>(true);
  const [clientCertCn, setClientCertCn] = useState('aegiscore-qradar-syslog.soc.internal');
  const [caFingerprint, setCaFingerprint] = useState(
    'SHA256:9F:4C:21:E8:A3:77:0B:6D:5E:14:8C:90:FA:3B:22:19'
  );

  const [isTesting, setIsTesting] = useState(false);
  const [autoProbeActive, setAutoProbeActive] = useState(true);
  const [testError, setTestError] = useState<string | null>(null);
  const [lastTestResult, setLastTestResult] = useState<{
    overallStatus: string;
    totalLatencyMs: number;
    testedAt: string;
    checks: QRadarCheckResult[];
    receipt: SiemDispatchReceiptSummary;
  } | null>(null);
  const [probeHistory, setProbeHistory] = useState<
    Array<{ id: string; testedAt: string; status: string; latencyMs: number; target: string }>
  >([]);
  const [copiedFrame, setCopiedFrame] = useState(false);

  const filteredEvents = useMemo(() => {
    const rank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 1 };
    const floor =
      minSeverity === 'critical' ? 4 : minSeverity === 'high' ? 3 : minSeverity === 'medium' ? 2 : 1;
    const matched = telemetryEvents.filter((ev) => (rank[ev.severity] || 1) >= floor);
    return (matched.length > 0 ? matched : telemetryEvents).slice(0, 6);
  }, [telemetryEvents, minSeverity]);

  const sampleLeefBatch = useMemo(() => {
    const sep = delimiterHex === '0x7C' ? '|' : '\t';
    const facCode = FACILITY_CODES[facility] ?? 20;
    const now = new Date();
    const nowIso = now.toISOString();
    const bsdStamp = now.toUTCString().slice(4, 25);

    return filteredEvents
      .map((ev) => {
        const sevSyslog =
          ev.severity === 'critical' ? 2 : ev.severity === 'high' ? 3 : ev.severity === 'medium' ? 4 : 6;
        const pri = facCode * 8 + sevSyslog;
        const qradarSev =
          ev.severity === 'critical' ? 10 : ev.severity === 'high' ? 8 : ev.severity === 'medium' ? 5 : 2;
        const leefHeader =
          leefVersion === '2.0'
            ? `LEEF:2.0|AegisCore|XDR-Command|4.2|${ev.action}|${delimiterHex}|`
            : `LEEF:1.0|AegisCore|XDR-Command|4.2|${ev.action}|`;
        const fields = [
          `devTime=${nowIso}`,
          `src=${ev.srcIp}`,
          `srcPort=${ev.srcPort}`,
          `dst=${ev.dstIp}`,
          `dstPort=${ev.dstPort}`,
          `proto=${ev.proto}`,
          `sev=${qradarSev}`,
          `cat=${ev.platform}`,
          `action=${ev.action}`,
          `mtlsCN=${enforceMtls ? clientCertCn : 'disabled'}`,
          `msg=${ev.message.replace(/[\t|\r\n]/g, ' ').slice(0, 100)}`,
        ].join(sep);

        if (syslogFormat === 'RFC3164') {
          return `<${pri}>${bsdStamp} ${logSourceId} ${leefHeader}${fields}`;
        }
        return `<${pri}>1 ${nowIso} ${logSourceId} AegisCore-XDR - ${ev.id} - ${leefHeader}${fields}`;
      })
      .join('\n');
  }, [filteredEvents, delimiterHex, facility, leefVersion, logSourceId, syslogFormat, enforceMtls, clientCertCn]);

  const runDestinationTest = useCallback(async () => {
    setIsTesting(true);
    setTestError(null);
    try {
      const res = await fetch('/api/siem/qradar/test-destination', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          host,
          port,
          protocol,
          leefVersion,
          delimiterHex,
          facility,
          logSourceId,
          tlsVersion,
          cipherSuite,
          enforceMtls,
          clientCertCn,
          caFingerprint,
          ocspStapling,
          sampleLeefFrame: sampleLeefBatch,
          eventCount: Math.max(1, filteredEvents.length),
        }),
      });
      const data = (await res.json()) as {
        error?: string;
        overallStatus?: string;
        totalLatencyMs?: number;
        checks?: QRadarCheckResult[];
        receipt?: SiemDispatchReceiptSummary;
      };
      if (!res.ok || !data.receipt || !data.checks) {
        setTestError(data.error || 'Automated destination test failed.');
        return;
      }
      const testedAt = new Date().toISOString().slice(11, 19) + 'Z';
      const overallStatus = data.overallStatus || 'VERIFIED_MTLS';
      const totalLatencyMs = data.totalLatencyMs ?? 25;
      setLastTestResult({
        overallStatus,
        totalLatencyMs,
        testedAt,
        checks: data.checks,
        receipt: data.receipt,
      });
      setProbeHistory((prev) =>
        [
          {
            id: data.receipt!.dispatchId,
            testedAt,
            status: overallStatus,
            latencyMs: totalLatencyMs,
            target: `${host}:${port}`,
          },
          ...prev,
        ].slice(0, 5)
      );
      onReceiptCreated?.(data.receipt);
    } catch {
      setTestError('Network error while executing automated QRadar destination probe.');
    } finally {
      setIsTesting(false);
    }
  }, [
    host,
    port,
    protocol,
    leefVersion,
    delimiterHex,
    facility,
    logSourceId,
    tlsVersion,
    cipherSuite,
    enforceMtls,
    clientCertCn,
    caFingerprint,
    ocspStapling,
    sampleLeefBatch,
    filteredEvents.length,
    onReceiptCreated,
  ]);

  useEffect(() => {
    if (!autoProbeActive) return;
    const timer = setInterval(() => {
      void runDestinationTest();
    }, 15000);
    return () => clearInterval(timer);
  }, [autoProbeActive, runDestinationTest]);

  const handleExportLeefFile = () => {
    const blob = new Blob([sampleLeefBatch], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `aegiscore_qradar_leef${leefVersion.replace('.', '')}_${new Date().toISOString().slice(0, 10)}.leef`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  const handleExportQRadarDsmConf = () => {
    const conf = `# IBM QRadar Log Source Configuration — TLS 1.3 + mTLS
# Generated by AegisCore XDR: ${new Date().toISOString()}
log_source_identifier = ${logSourceId}
collector_host = ${host}
collector_port = ${port}
transport_protocol = ${protocol}
tls_version = ${tlsVersion}
tls_cipher_suite = ${cipherSuite}
mtls_client_cert_verify = ${enforceMtls ? 'true' : 'false'}
mtls_client_cert_cn = ${clientCertCn}
mtls_root_ca_pin = ${caFingerprint}
ocsp_stapling = ${ocspStapling ? 'true' : 'false'}
syslog_framing = ${syslogFormat}
syslog_facility = ${facility}
leef_version = ${leefVersion}
leef_delimiter = ${delimiterHex}
min_severity_floor = ${minSeverity}
dsm_type = Universal_LEEF
`;
    const blob = new Blob([conf], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `qradar_log_source_${logSourceId.toLowerCase()}.conf`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  const handleExportRsyslogMtlsConf = () => {
    const conf = `# rsyslog RFC 5425 TLS 1.3 + Mutual Certificate Authentication (mTLS) Forwarder
# Target: IBM QRadar Event Collector (${host}:${port})
# Generated: ${new Date().toISOString()}

global(
  DefaultNetstreamDriver="gtls"
  DefaultNetstreamDriverCAFile="/etc/aegiscore/certs/qradar-ca-chain.pem"
  DefaultNetstreamDriverCertFile="/etc/aegiscore/certs/${clientCertCn}.crt"
  DefaultNetstreamDriverKeyFile="/etc/aegiscore/certs/${clientCertCn}.key"
)

action(
  type="omfwd"
  name="aegiscore_qradar_mtls_syslog"
  target="${host}"
  port="${port}"
  protocol="tcp"
  TCP_Framing="octet-counted"
  StreamDriver="gtls"
  StreamDriverMode="1"
  StreamDriverAuthMode="${enforceMtls ? 'x509/name' : 'anon'}"
  StreamDriverPermittedPeers="${host}"
  gnutlsPriorityString="NORMAL:-VERS-ALL:+${tlsVersion.includes('1.3') ? 'VERS-TLS1.3' : 'VERS-TLS1.2'}:+AEAD"
  queue.type="LinkedList"
  queue.filename="qradar_mtls_queue"
  queue.saveOnShutdown="on"
  action.resumeRetryCount="-1"
)
# Root CA SHA-256 Pin: ${caFingerprint}
`;
    const blob = new Blob([conf], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `rsyslog_qradar_mtls_${new Date().toISOString().slice(0, 10)}.conf`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  const handleCopyFrame = () => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(sampleLeefBatch);
    }
    setCopiedFrame(true);
    setTimeout(() => setCopiedFrame(false), 2000);
  };

  return (
    <section
      aria-label="IBM QRadar LEEF and Syslog Export Configuration"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-5"
    >
      <div className="space-y-4">
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 pb-3.5 border-b border-slate-800">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span className="text-amber-300 font-semibold">IBM QRadar SIEM</span>
              <span aria-hidden="true">·</span>
              <span>
                LEEF {leefVersion} / RFC 5425 {enforceMtls ? 'mTLS' : 'TLS'}
              </span>
              <span aria-hidden="true">·</span>
              <span className={secretConfigured ? 'text-emerald-400' : 'text-slate-500'}>
                {secretConfigured ? 'QRADAR_SEC_TOKEN Active' : 'Schema Probe Ready'}
              </span>
            </div>
            <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
              <Server className="w-4 h-4 text-amber-400 shrink-0" />
              <span>QRadar LEEF / Syslog TLS 1.3 mTLS Forwarder</span>
            </h2>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setAutoProbeActive((prev) => !prev)}
              className={`px-2.5 py-1.5 rounded-lg text-xs font-mono font-semibold border inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                autoProbeActive
                  ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                  : 'bg-slate-950 border-slate-700 text-slate-300 hover:text-slate-100'
              }`}
              title="Toggle real-time 15-second Syslog TLS forwarding and mTLS probe"
            >
              {autoProbeActive ? (
                <>
                  <Square className="w-3 h-3 text-emerald-400" />
                  <span>{sf.streamingActive} (15s)</span>
                </>
              ) : (
                <>
                  <Play className="w-3 h-3 text-cyan-400" />
                  <span>{sf.startRealTime}</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => void runDestinationTest()}
              disabled={isTesting}
              className="px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isTesting ? 'animate-spin' : ''}`} />
              <span>{isTesting ? sf.testing : sf.testDestination}</span>
            </button>
          </div>
        </div>

        {/* Configuration Fields */}
        <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 text-xs font-mono">
          <div className="sm:col-span-6 space-y-1">
            <label htmlFor="qradar-host" className="text-slate-400 block">
              Event Collector FQDN / IP
            </label>
            <input
              id="qradar-host"
              type="text"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="sm:col-span-2 space-y-1">
            <label htmlFor="qradar-port" className="text-slate-400 block">
              Port
            </label>
            <input
              id="qradar-port"
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => setPort(Number(e.target.value))}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-2 text-slate-100 tabular-nums focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="sm:col-span-4 space-y-1">
            <label htmlFor="qradar-logsource" className="text-slate-400 block">
              Log Source Identifier
            </label>
            <input
              id="qradar-logsource"
              type="text"
              value={logSourceId}
              onChange={(e) => setLogSourceId(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="sm:col-span-5 space-y-1">
            <label htmlFor="qradar-protocol" className="text-slate-400 block">
              Syslog Transport
            </label>
            <select
              id="qradar-protocol"
              value={protocol}
              onChange={(e) => {
                const next = e.target.value as typeof protocol;
                setProtocol(next);
                if (next.includes('TLS')) setPort(6514);
                else setPort(514);
              }}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-2 text-slate-100 focus:outline-none focus:border-cyan-500 cursor-pointer"
            >
              <option value="Syslog RFC 5425 (TLS 1.3 mTLS)">Syslog RFC 5425 (TLS 1.3 mTLS)</option>
              <option value="Syslog RFC 5424 (TCP)">Syslog RFC 5424 (TCP)</option>
              <option value="Syslog UDP 514">Syslog UDP 514</option>
            </select>
          </div>

          <div className="sm:col-span-2 space-y-1">
            <label htmlFor="qradar-leef-ver" className="text-slate-400 block">
              LEEF Ver
            </label>
            <select
              id="qradar-leef-ver"
              value={leefVersion}
              onChange={(e) => setLeefVersion(e.target.value as '2.0' | '1.0')}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2 py-2 text-slate-100 focus:outline-none focus:border-cyan-500 cursor-pointer"
            >
              <option value="2.0">LEEF 2.0</option>
              <option value="1.0">LEEF 1.0</option>
            </select>
          </div>

          <div className="sm:col-span-3 space-y-1">
            <label htmlFor="qradar-delim" className="text-slate-400 block">
              Delimiter
            </label>
            <select
              id="qradar-delim"
              value={delimiterHex}
              onChange={(e) => setDelimiterHex(e.target.value as '0x09' | '0x7C')}
              disabled={leefVersion === '1.0'}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2 py-2 text-slate-100 disabled:opacity-50 focus:outline-none focus:border-cyan-500 cursor-pointer"
            >
              <option value="0x09">0x09 (Tab)</option>
              <option value="0x7C">0x7C (Pipe |)</option>
            </select>
          </div>

          <div className="sm:col-span-2 space-y-1">
            <label htmlFor="qradar-facility" className="text-slate-400 block">
              Facility
            </label>
            <select
              id="qradar-facility"
              value={facility}
              onChange={(e) => setFacility(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2 py-2 text-slate-100 focus:outline-none focus:border-cyan-500 cursor-pointer"
            >
              {Object.keys(FACILITY_CODES).map((fac) => (
                <option key={fac} value={fac}>
                  {fac}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* TLS 1.3 Encryption & Mutual Certificate Authentication (mTLS) Block */}
        <div className="rounded-lg bg-slate-950 border border-slate-800 p-3.5 space-y-3 text-xs font-mono">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800/80">
            <span className="inline-flex items-center gap-1.5 text-amber-300 font-semibold">
              <Lock className="w-3.5 h-3.5 shrink-0" />
              <span>{sf.tlsMtlsSectionTitle}</span>
            </span>
            <span className="text-[11px] text-emerald-400">
              {enforceMtls && protocol.includes('TLS') ? 'RFC 5425 mTLS Enforced' : 'Standard Transport'}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
            <div className="sm:col-span-5 space-y-1">
              <label htmlFor="qradar-tls-ver" className="text-[11px] text-slate-400 block">
                {sf.tlsVersionLabel}
              </label>
              <select
                id="qradar-tls-ver"
                value={tlsVersion}
                onChange={(e) => setTlsVersion(e.target.value as typeof tlsVersion)}
                className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-100 focus:outline-none focus:border-cyan-500 cursor-pointer"
              >
                <option value="TLS 1.3 (RFC 8446)">TLS 1.3 (RFC 8446)</option>
                <option value="TLS 1.2 (FIPS 140-3)">TLS 1.2 (FIPS 140-3)</option>
              </select>
            </div>

            <div className="sm:col-span-7 space-y-1">
              <label htmlFor="qradar-cipher" className="text-[11px] text-slate-400 block">
                {sf.cipherSuiteLabel}
              </label>
              <select
                id="qradar-cipher"
                value={cipherSuite}
                onChange={(e) => setCipherSuite(e.target.value as typeof cipherSuite)}
                className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-amber-300 focus:outline-none focus:border-cyan-500 cursor-pointer"
              >
                <option value="TLS_AES_256_GCM_SHA384">TLS_AES_256_GCM_SHA384</option>
                <option value="TLS_CHACHA20_POLY1305_SHA256">TLS_CHACHA20_POLY1305_SHA256</option>
                <option value="TLS_AES_128_GCM_SHA256">TLS_AES_128_GCM_SHA256</option>
                <option value="ECDHE-ECDSA-AES256-GCM-SHA384">ECDHE-ECDSA-AES256-GCM-SHA384</option>
              </select>
            </div>

            <div className="sm:col-span-6 space-y-1">
              <label htmlFor="qradar-client-cn" className="text-[11px] text-slate-400 block">
                {sf.clientCertCnLabel}
              </label>
              <input
                id="qradar-client-cn"
                type="text"
                value={clientCertCn}
                onChange={(e) => setClientCertCn(e.target.value)}
                disabled={!enforceMtls}
                className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200 disabled:opacity-50 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="sm:col-span-6 space-y-1">
              <label htmlFor="qradar-ca-pin" className="text-[11px] text-slate-400 block">
                {sf.caFingerprintLabel}
              </label>
              <input
                id="qradar-ca-pin"
                type="text"
                value={caFingerprint}
                onChange={(e) => setCaFingerprint(e.target.value)}
                className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-cyan-300 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px]">
            <div className="flex flex-wrap items-center gap-3">
              <label className="inline-flex items-center gap-1.5 text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enforceMtls}
                  onChange={(e) => setEnforceMtls(e.target.checked)}
                  className="accent-cyan-400 cursor-pointer"
                />
                <span>{sf.mtlsEnforcedLabel}</span>
              </label>
              <label className="inline-flex items-center gap-1.5 text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={ocspStapling}
                  onChange={(e) => setOcspStapling(e.target.checked)}
                  className="accent-cyan-400 cursor-pointer"
                />
                <span>{sf.ocspStaplingLabel}</span>
              </label>
            </div>

            <div className="flex items-center gap-3">
              <label className="inline-flex items-center gap-1.5 text-slate-400">
                <span>Header:</span>
                <select
                  aria-label="Syslog header format"
                  value={syslogFormat}
                  onChange={(e) => setSyslogFormat(e.target.value as 'RFC5424' | 'RFC3164')}
                  className="bg-slate-900 border border-slate-700 rounded px-1.5 py-0.5 text-slate-200 focus:outline-none cursor-pointer"
                >
                  <option value="RFC5424">RFC 5424</option>
                  <option value="RFC3164">RFC 3164</option>
                </select>
              </label>
              <label className="inline-flex items-center gap-1.5 text-slate-400">
                <span>Severity:</span>
                <select
                  aria-label="Minimum QRadar export severity"
                  value={minSeverity}
                  onChange={(e) => setMinSeverity(e.target.value as typeof minSeverity)}
                  className="bg-slate-900 border border-slate-700 rounded px-1.5 py-0.5 text-amber-300 focus:outline-none cursor-pointer"
                >
                  <option value="all">All ({telemetryEvents.length})</option>
                  <option value="medium">Medium+</option>
                  <option value="high">High &amp; Crit</option>
                  <option value="critical">Critical Only</option>
                </select>
              </label>
            </div>
          </div>
        </div>

        {/* Automated Destination Test Results */}
        {testError && (
          <div
            role="alert"
            className="rounded-lg bg-rose-950/30 border border-rose-800/80 px-3.5 py-2.5 text-xs font-mono text-rose-300"
          >
            {testError}
          </div>
        )}

        {lastTestResult && (
          <div className="rounded-lg bg-slate-950 border border-slate-800 p-3.5 space-y-2.5 text-xs font-mono">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800 tabular-nums">
              <span className="inline-flex items-center gap-1.5 text-emerald-400 font-semibold">
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                <span>
                  {lastTestResult.overallStatus} · {lastTestResult.totalLatencyMs} ms
                </span>
              </span>
              <span className="text-slate-400">
                {lastTestResult.testedAt} · {lastTestResult.receipt.dispatchId}
              </span>
            </div>
            <div className="space-y-1.5">
              {lastTestResult.checks.map((chk) => (
                <div
                  key={chk.step}
                  className="flex items-start justify-between gap-3 text-[11px] tabular-nums"
                >
                  <div className="flex items-start gap-2 min-w-0">
                    {chk.status === 'PASS' ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                    ) : (
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                    )}
                    <div className="min-w-0">
                      <span className="text-slate-200 font-semibold">{chk.step}:</span>{' '}
                      <span className="text-slate-400">{chk.detail}</span>
                    </div>
                  </div>
                  <span className="text-slate-500 whitespace-nowrap shrink-0">
                    {chk.latencyMs}ms
                  </span>
                </div>
              ))}
            </div>
            {probeHistory.length > 1 && (
              <div className="pt-2 border-t border-slate-800/80 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10.5px] text-slate-500 tabular-nums">
                <span>Recent Probes:</span>
                {probeHistory.slice(0, 4).map((p) => (
                  <span key={p.id} className="text-slate-400">
                    {p.testedAt} ({p.latencyMs}ms)
                  </span>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Live RFC + LEEF Wire Preview */}
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
            <span className="text-slate-400 inline-flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-cyan-400" />
              <span>Live {syslogFormat} + LEEF {leefVersion} Wire Preview</span>
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleCopyFrame}
                className="text-slate-300 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
              >
                {copiedFrame ? (
                  <>
                    <Check className="w-3 h-3 text-emerald-400" />
                    <span className="text-emerald-300">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3" />
                    <span>Copy</span>
                  </>
                )}
              </button>
              <span className="text-slate-700" aria-hidden="true">·</span>
              <button
                type="button"
                onClick={handleExportRsyslogMtlsConf}
                className="text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>{sf.exportRsyslogMtls}</span>
              </button>
              <span className="text-slate-700" aria-hidden="true">·</span>
              <button
                type="button"
                onClick={handleExportQRadarDsmConf}
                className="text-amber-300 hover:text-amber-200 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>DSM .conf</span>
              </button>
              <span className="text-slate-700" aria-hidden="true">·</span>
              <button
                type="button"
                onClick={handleExportLeefFile}
                className="text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1 font-semibold whitespace-nowrap cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>Export .leef</span>
              </button>
            </div>
          </div>
          <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-[10.5px] font-mono text-slate-300 overflow-x-auto max-h-36 leading-relaxed">
            {sampleLeefBatch}
          </pre>
        </div>
      </div>
    </section>
  );
};
