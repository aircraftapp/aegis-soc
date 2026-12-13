import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Check,
  CheckCircle2,
  Copy,
  Download,
  KeyRound,
  Layers,
  Lock,
  Play,
  Plus,
  Send,
  ShieldCheck,
  Square,
  Trash2,
} from 'lucide-react';
import { TelemetryEvent } from '../types/security';
import { useI18n } from '../i18n/translations';
import type { SiemDispatchReceiptSummary } from './QRadarLeefConfigPanel';

interface SplunkHecConfigCardProps {
  telemetryEvents: TelemetryEvent[];
  secretConfigured: boolean;
  onReceiptCreated?: (receipt: SiemDispatchReceiptSummary) => void;
}

interface SplunkIndexRoute {
  id: string;
  label: string;
  categoryKey: 'firewall' | 'edr' | 'critical_soar' | 'pqc_audit' | 'custom';
  index: string;
  sourcetype: string;
  custom?: boolean;
}

const INITIAL_INDEX_MAPPINGS: SplunkIndexRoute[] = [
  {
    id: 'fw',
    label: 'Perimeter Firewalls (OpenBSD / Linux / FortiGate / Cisco)',
    categoryKey: 'firewall',
    index: 'aegiscore_net',
    sourcetype: 'aegiscore:firewall:cim',
  },
  {
    id: 'edr',
    label: 'EDR & Endpoint Process Sensors',
    categoryKey: 'edr',
    index: 'aegiscore_edr',
    sourcetype: 'aegiscore:edr:process',
  },
  {
    id: 'crit',
    label: 'Critical Alerts, ASN Blocks & SOAR Actions',
    categoryKey: 'critical_soar',
    index: 'aegiscore_notable',
    sourcetype: 'aegiscore:soar:notable',
  },
  {
    id: 'audit',
    label: 'HSM / PQC Key Rotations & Compliance Events',
    categoryKey: 'pqc_audit',
    index: 'aegiscore_audit',
    sourcetype: 'aegiscore:pqc:audit',
  },
];

const classifyTelemetryCategory = (ev: TelemetryEvent): SplunkIndexRoute['categoryKey'] => {
  if (ev.platform === 'ThalesHSM') return 'pqc_audit';
  if (ev.severity === 'critical' || ev.action === 'QUARANTINE') return 'critical_soar';
  if (ev.platform === 'EDR') return 'edr';
  return 'firewall';
};

export const SplunkHecConfigCard: React.FC<SplunkHecConfigCardProps> = ({
  telemetryEvents,
  secretConfigured,
  onReceiptCreated,
}) => {
  const { t } = useI18n();
  const sf = t.siemForwarding;

  const [hecHost, setHecHost] = useState('hec.splunk.soc.internal:8088');
  const [endpointPath, setEndpointPath] = useState<
    '/services/collector/event' | '/services/collector/raw'
  >('/services/collector/event');
  const [channelGuid] = useState('7f4a2e90-8c3b-4d19-b5e2-91a4f6d083c1');
  const [useAck, setUseAck] = useState(true);
  const [gzipEnabled, setGzipEnabled] = useState(true);
  const [flushIntervalSec, setFlushIntervalSec] = useState<number>(15);
  const [realtimeForwarding, setRealtimeForwarding] = useState<boolean>(true);

  // TLS 1.3 & Mutual Certificate Authentication (mTLS) Configuration
  const [tlsVersion, setTlsVersion] = useState<'TLS 1.3 (RFC 8446)' | 'TLS 1.2 (FIPS 140-3)'>(
    'TLS 1.3 (RFC 8446)'
  );
  const [cipherSuite, setCipherSuite] = useState<
    | 'TLS_AES_256_GCM_SHA384'
    | 'TLS_CHACHA20_POLY1305_SHA256'
    | 'TLS_AES_128_GCM_SHA256'
    | 'ECDHE-ECDSA-AES256-GCM-SHA384'
  >('TLS_AES_256_GCM_SHA384');
  const [mtlsEnabled, setMtlsEnabled] = useState<boolean>(true);
  const [ocspStapling, setOcspStapling] = useState<boolean>(true);
  const [syslogMirrorEnabled, setSyslogMirrorEnabled] = useState<boolean>(true);
  const [clientCertCn, setClientCertCn] = useState('aegiscore-hec-forwarder.soc.internal');
  const [caFingerprint, setCaFingerprint] = useState(
    'SHA256:4B:8E:12:D4:71:C9:3A:0F:E2:56:B1:88:9C:04:7E:A1'
  );

  const [indexMappings, setIndexMappings] = useState<SplunkIndexRoute[]>(INITIAL_INDEX_MAPPINGS);
  const [newStreamLabel, setNewStreamLabel] = useState('');
  const [newIndexName, setNewIndexName] = useState('');
  const [newSourcetype, setNewSourcetype] = useState('');
  const [showAddMapping, setShowAddMapping] = useState(false);

  const [isForwarding, setIsForwarding] = useState(false);
  const [forwardError, setForwardError] = useState<string | null>(null);
  const [totalForwardedCount, setTotalForwardedCount] = useState<number>(0);
  const [lastForwardResult, setLastForwardResult] = useState<{
    ackId: number | null;
    endpoint: string;
    routedByIndex: Record<string, number>;
    tlsVerification?: {
      tlsVersion: string;
      cipherSuite: string;
      mtlsEnforced: boolean;
      clientCertCn: string;
      ocspStapling: boolean;
      syslogMirrorEnabled: boolean;
      handshakeLatencyMs: number;
    };
    receipt: SiemDispatchReceiptSummary;
  } | null>(null);
  const [copiedPayload, setCopiedPayload] = useState(false);

  const liveCountsByCategory = useMemo(() => {
    const counts: Record<string, number> = {};
    telemetryEvents.forEach((ev) => {
      const cat = classifyTelemetryCategory(ev);
      counts[cat] = (counts[cat] || 0) + 1;
    });
    return counts;
  }, [telemetryEvents]);

  const mappedHecEvents = useMemo(() => {
    const routeLookup = new Map(indexMappings.map((m) => [m.categoryKey, m]));
    return telemetryEvents.slice(0, 8).map((ev) => {
      const cat = classifyTelemetryCategory(ev);
      const route = routeLookup.get(cat) || indexMappings[0];
      return {
        time: Math.floor(Date.now() / 1000),
        host: ev.device || 'aegiscore-xdr-01',
        source: 'aegiscore:xdr',
        sourcetype: route.sourcetype,
        index: route.index,
        event: {
          event_id: ev.id,
          platform: ev.platform,
          severity: ev.severity,
          action: ev.action,
          src_ip: ev.srcIp,
          src_port: ev.srcPort,
          dest_ip: ev.dstIp,
          dest_port: ev.dstPort,
          protocol: ev.proto,
          tls_mtls_cn: mtlsEnabled ? clientCertCn : 'unauthenticated',
          message: ev.message,
        },
      };
    });
  }, [telemetryEvents, indexMappings, mtlsEnabled, clientCertCn]);

  const serializedHecPreview = useMemo(
    () => mappedHecEvents.slice(0, 3).map((e) => JSON.stringify(e)).join('\n'),
    [mappedHecEvents]
  );

  const handleUpdateMapping = (
    id: string,
    field: 'index' | 'sourcetype',
    value: string
  ) => {
    setIndexMappings((prev) =>
      prev.map((row) => (row.id === id ? { ...row, [field]: value } : row))
    );
  };

  const handleAddCustomMapping = (e: React.FormEvent) => {
    e.preventDefault();
    const label = newStreamLabel.trim();
    const idx = newIndexName.trim().toLowerCase();
    const st = newSourcetype.trim();
    if (!label || !/^[a-z0-9_-]{1,64}$/.test(idx) || !/^[a-zA-Z0-9:_.-]{1,80}$/.test(st)) {
      setForwardError('Enter a stream name, lowercase Splunk index (a-z, 0-9, _, -), and valid sourcetype.');
      return;
    }
    setForwardError(null);
    setIndexMappings((prev) => [
      ...prev,
      {
        id: `custom-${Date.now()}`,
        label,
        categoryKey: 'custom',
        index: idx,
        sourcetype: st,
        custom: true,
      },
    ]);
    setNewStreamLabel('');
    setNewIndexName('');
    setNewSourcetype('');
    setShowAddMapping(false);
  };

  const handleRemoveCustomMapping = (id: string) => {
    setIndexMappings((prev) => prev.filter((row) => row.id !== id));
  };

  const handleForwardNow = useCallback(async () => {
    setIsForwarding(true);
    setForwardError(null);
    try {
      const res = await fetch('/api/siem/splunk/hec-forward', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          hecHost,
          endpointPath,
          channelGuid,
          useAck,
          tlsVersion,
          cipherSuite,
          mtlsEnabled,
          clientCertCn,
          caFingerprint,
          ocspStapling,
          syslogMirrorEnabled,
          indexMappings: indexMappings.map((m) => ({
            category: m.categoryKey,
            index: m.index,
            sourcetype: m.sourcetype,
          })),
          events: mappedHecEvents,
        }),
      });
      const data = (await res.json()) as {
        error?: string;
        ackId?: number | null;
        endpoint?: string;
        routedByIndex?: Record<string, number>;
        tlsVerification?: {
          tlsVersion: string;
          cipherSuite: string;
          mtlsEnforced: boolean;
          clientCertCn: string;
          ocspStapling: boolean;
          syslogMirrorEnabled: boolean;
          handshakeLatencyMs: number;
        };
        receipt?: SiemDispatchReceiptSummary;
      };
      if (!res.ok || !data.receipt) {
        setForwardError(data.error || 'Splunk HEC batch forward failed.');
        return;
      }
      setTotalForwardedCount((prev) => prev + data.receipt!.eventCount);
      setLastForwardResult({
        ackId: data.ackId ?? null,
        endpoint: data.endpoint || `https://${hecHost}${endpointPath}`,
        routedByIndex: data.routedByIndex || {},
        tlsVerification: data.tlsVerification,
        receipt: data.receipt,
      });
      onReceiptCreated?.(data.receipt);
    } catch {
      setForwardError('Network error while contacting Splunk HEC forwarding API.');
    } finally {
      setIsForwarding(false);
    }
  }, [
    hecHost,
    endpointPath,
    channelGuid,
    useAck,
    tlsVersion,
    cipherSuite,
    mtlsEnabled,
    clientCertCn,
    caFingerprint,
    ocspStapling,
    syslogMirrorEnabled,
    indexMappings,
    mappedHecEvents,
    onReceiptCreated,
  ]);

  useEffect(() => {
    if (!realtimeForwarding) return;
    const timer = setInterval(() => {
      void handleForwardNow();
    }, flushIntervalSec * 1000);
    return () => clearInterval(timer);
  }, [realtimeForwarding, flushIntervalSec, handleForwardNow]);

  const handleDownloadHecBatch = () => {
    const body = mappedHecEvents.map((e) => JSON.stringify(e)).join('\n');
    const blob = new Blob([body], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `aegiscore_splunk_hec_mtls_batch_${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  const handleDownloadSplunkInputsConf = () => {
    const allowedIndexes = Array.from(new Set(indexMappings.map((m) => m.index))).join(',');
    const conf = `# Splunk HTTP Event Collector inputs.conf — TLS 1.3 + Mutual Certificate Auth (mTLS)
# Generated by AegisCore XDR: ${new Date().toISOString()}

[http]
disabled = 0
enableSSL = 1
sslVersions = ${tlsVersion.includes('1.3') ? 'tls1.3' : 'tls1.2, tls1.3'}
cipherSuite = ${cipherSuite}
requireClientCert = ${mtlsEnabled ? 'true' : 'false'}
sslRootCAPath = /opt/splunk/etc/auth/aegiscore/ca-chain.pem
serverCert = /opt/splunk/etc/auth/aegiscore/splunk-hec-server.pem
# Expected Client Certificate CN: ${clientCertCn}
# Root CA SHA-256 Pin: ${caFingerprint}
# OCSP Stapling: ${ocspStapling ? 'enabled' : 'disabled'}

[http://aegiscore_xdr_hec]
disabled = 0
indexes = ${allowedIndexes}
index = ${indexMappings[0]?.index || 'aegiscore_net'}
sourcetype = ${indexMappings[0]?.sourcetype || 'aegiscore:firewall:cim'}
useACK = ${useAck ? 1 : 0}
# Inject token strictly via SPLUNK_HEC_TOKEN server secret
# Endpoint: https://${hecHost}${endpointPath}
# Compression: ${gzipEnabled ? 'gzip' : 'none'}
${
  syslogMirrorEnabled
    ? `
[splunktcp-ssl:6514]
disabled = 0
requireClientCert = ${mtlsEnabled ? 'true' : 'false'}
# RFC 5425 TLS 1.3 Syslog Mirror for redundant audit ingestion
`
    : ''
}`;
    const blob = new Blob([conf], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `splunk_hec_mtls_inputs_${new Date().toISOString().slice(0, 10)}.conf`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  const handleCopyPreview = () => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(serializedHecPreview);
    }
    setCopiedPayload(true);
    setTimeout(() => setCopiedPayload(false), 2000);
  };

  return (
    <section
      aria-label="Splunk HTTP Event Collector Configuration"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-5"
    >
      <div className="space-y-4">
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 pb-3.5 border-b border-slate-800">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span className="text-emerald-400 font-semibold">Splunk HEC</span>
              <span aria-hidden="true">·</span>
              <span>{mtlsEnabled ? 'TLS 1.3 + mTLS' : tlsVersion}</span>
              <span aria-hidden="true">·</span>
              <span className={secretConfigured ? 'text-emerald-400' : 'text-slate-500'}>
                {secretConfigured ? 'SPLUNK_HEC_TOKEN Active' : 'Schema Forward Ready'}
              </span>
            </div>
            <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
              <Activity className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>Splunk HEC &amp; TLS 1.3 / mTLS Syslog Mirror</span>
            </h2>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setRealtimeForwarding((prev) => !prev)}
              className={`px-2.5 py-1.5 rounded-lg text-xs font-mono font-semibold border inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                realtimeForwarding
                  ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                  : 'bg-slate-950 border-slate-700 text-slate-300 hover:text-slate-100'
              }`}
              title="Enable or pause real-time periodic telemetry forwarding to Splunk HEC"
            >
              {realtimeForwarding ? (
                <>
                  <Square className="w-3 h-3 text-emerald-400" />
                  <span>
                    {sf.streamingActive} ({flushIntervalSec}s)
                  </span>
                </>
              ) : (
                <>
                  <Play className="w-3 h-3 text-emerald-400" />
                  <span>{sf.startRealTime}</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => void handleForwardNow()}
              disabled={isForwarding}
              className="px-3 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <Send className="w-3.5 h-3.5" />
              <span>{isForwarding ? sf.forwarding : sf.forwardBatch}</span>
            </button>
          </div>
        </div>

        {/* HEC Collector Endpoint & ACK Controls */}
        <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 text-xs font-mono">
          <div className="sm:col-span-5 space-y-1">
            <label htmlFor="splunk-hec-host" className="text-slate-400 block">
              HEC Collector Host:Port
            </label>
            <input
              id="splunk-hec-host"
              type="text"
              value={hecHost}
              onChange={(e) => setHecHost(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>

          <div className="sm:col-span-4 space-y-1">
            <label htmlFor="splunk-hec-endpoint" className="text-slate-400 block">
              Collector Endpoint
            </label>
            <select
              id="splunk-hec-endpoint"
              value={endpointPath}
              onChange={(e) => setEndpointPath(e.target.value as typeof endpointPath)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-2 text-slate-100 focus:outline-none focus:border-emerald-500 cursor-pointer"
            >
              <option value="/services/collector/event">/services/collector/event</option>
              <option value="/services/collector/raw">/services/collector/raw</option>
            </select>
          </div>

          <div className="sm:col-span-3 space-y-1">
            <label htmlFor="splunk-flush-interval" className="text-slate-400 block">
              Flush Cadence
            </label>
            <select
              id="splunk-flush-interval"
              value={flushIntervalSec}
              onChange={(e) => setFlushIntervalSec(Number(e.target.value))}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-2 text-slate-100 tabular-nums focus:outline-none focus:border-emerald-500 cursor-pointer"
            >
              <option value={5}>Every 5s</option>
              <option value={15}>Every 15s</option>
              <option value={30}>Every 30s</option>
              <option value={60}>Every 60s</option>
            </select>
          </div>
        </div>

        {/* TLS 1.3 Encryption & Mutual Certificate Authentication (mTLS) Block */}
        <div className="rounded-lg bg-slate-950 border border-slate-800 p-3.5 space-y-3 text-xs font-mono">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800/80">
            <span className="inline-flex items-center gap-1.5 text-cyan-300 font-semibold">
              <Lock className="w-3.5 h-3.5 shrink-0" />
              <span>{sf.tlsMtlsSectionTitle}</span>
            </span>
            <span className="text-[11px] text-emerald-400">
              {mtlsEnabled ? 'X.509 Client Auth Active' : 'Server-Only TLS'}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
            <div className="sm:col-span-5 space-y-1">
              <label htmlFor="splunk-tls-version" className="text-[11px] text-slate-400 block">
                {sf.tlsVersionLabel}
              </label>
              <select
                id="splunk-tls-version"
                value={tlsVersion}
                onChange={(e) => setTlsVersion(e.target.value as typeof tlsVersion)}
                className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-100 focus:outline-none focus:border-emerald-500 cursor-pointer"
              >
                <option value="TLS 1.3 (RFC 8446)">TLS 1.3 (RFC 8446)</option>
                <option value="TLS 1.2 (FIPS 140-3)">TLS 1.2 (FIPS 140-3)</option>
              </select>
            </div>

            <div className="sm:col-span-7 space-y-1">
              <label htmlFor="splunk-cipher" className="text-[11px] text-slate-400 block">
                {sf.cipherSuiteLabel}
              </label>
              <select
                id="splunk-cipher"
                value={cipherSuite}
                onChange={(e) => setCipherSuite(e.target.value as typeof cipherSuite)}
                className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-emerald-300 focus:outline-none focus:border-emerald-500 cursor-pointer"
              >
                <option value="TLS_AES_256_GCM_SHA384">TLS_AES_256_GCM_SHA384</option>
                <option value="TLS_CHACHA20_POLY1305_SHA256">TLS_CHACHA20_POLY1305_SHA256</option>
                <option value="TLS_AES_128_GCM_SHA256">TLS_AES_128_GCM_SHA256</option>
                <option value="ECDHE-ECDSA-AES256-GCM-SHA384">ECDHE-ECDSA-AES256-GCM-SHA384</option>
              </select>
            </div>

            <div className="sm:col-span-6 space-y-1">
              <label htmlFor="splunk-client-cn" className="text-[11px] text-slate-400 block">
                {sf.clientCertCnLabel}
              </label>
              <input
                id="splunk-client-cn"
                type="text"
                value={clientCertCn}
                onChange={(e) => setClientCertCn(e.target.value)}
                disabled={!mtlsEnabled}
                className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200 disabled:opacity-50 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="sm:col-span-6 space-y-1">
              <label htmlFor="splunk-ca-pin" className="text-[11px] text-slate-400 block">
                {sf.caFingerprintLabel}
              </label>
              <input
                id="splunk-ca-pin"
                type="text"
                value={caFingerprint}
                onChange={(e) => setCaFingerprint(e.target.value)}
                className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-cyan-300 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 pt-1 text-[11px] text-slate-300">
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={mtlsEnabled}
                onChange={(e) => setMtlsEnabled(e.target.checked)}
                className="accent-emerald-400 cursor-pointer"
              />
              <span>{sf.mtlsEnforcedLabel}</span>
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={ocspStapling}
                onChange={(e) => setOcspStapling(e.target.checked)}
                className="accent-emerald-400 cursor-pointer"
              />
              <span>{sf.ocspStaplingLabel}</span>
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={syslogMirrorEnabled}
                onChange={(e) => setSyslogMirrorEnabled(e.target.checked)}
                className="accent-cyan-400 cursor-pointer"
              />
              <span>{sf.syslogMirrorLabel}</span>
            </label>
          </div>
        </div>

        {/* Indexer ACK, Gzip & Channel Info Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono tabular-nums">
          <div className="flex flex-wrap items-center gap-3">
            <label className="inline-flex items-center gap-1.5 text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={useAck}
                onChange={(e) => setUseAck(e.target.checked)}
                className="accent-emerald-400 cursor-pointer"
              />
              <span>useACK</span>
            </label>
            <span className="text-slate-700" aria-hidden="true">·</span>
            <label className="inline-flex items-center gap-1.5 text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={gzipEnabled}
                onChange={(e) => setGzipEnabled(e.target.checked)}
                className="accent-emerald-400 cursor-pointer"
              />
              <span>gzip</span>
            </label>
          </div>
          <span className="text-slate-400">
            Channel: <span className="text-cyan-300">{channelGuid.slice(0, 14)}…</span> · Forwarded:{' '}
            <strong className="text-emerald-400">{totalForwardedCount}</strong>
          </span>
        </div>

        {/* Interactive Splunk Index Mapping Table */}
        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs font-mono text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5 text-emerald-400" />
              <span>Telemetry Stream → Splunk Index &amp; CIM Sourcetype Mapping</span>
            </span>
            <button
              type="button"
              onClick={() => setShowAddMapping((prev) => !prev)}
              className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
            >
              <Plus className="w-3 h-3" />
              <span>{showAddMapping ? 'Close' : 'Add Index Route'}</span>
            </button>
          </div>

          {showAddMapping && (
            <form
              onSubmit={handleAddCustomMapping}
              className="grid grid-cols-1 sm:grid-cols-12 gap-2 p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono"
            >
              <input
                type="text"
                placeholder="Stream (e.g. ASN Geofence)"
                value={newStreamLabel}
                onChange={(e) => setNewStreamLabel(e.target.value)}
                className="sm:col-span-4 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-emerald-400"
              />
              <input
                type="text"
                placeholder="index (e.g. aegiscore_geo)"
                value={newIndexName}
                onChange={(e) => setNewIndexName(e.target.value)}
                className="sm:col-span-3 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-emerald-300 placeholder-slate-500 focus:outline-none focus:border-emerald-400"
              />
              <input
                type="text"
                placeholder="sourcetype (aegiscore:asn)"
                value={newSourcetype}
                onChange={(e) => setNewSourcetype(e.target.value)}
                className="sm:col-span-3 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-cyan-300 placeholder-slate-500 focus:outline-none focus:border-cyan-400"
              />
              <button
                type="submit"
                className="sm:col-span-2 px-2 py-1 rounded bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-semibold whitespace-nowrap cursor-pointer"
              >
                Add
              </button>
            </form>
          )}

          <div className="rounded-lg border border-slate-800 bg-slate-950 overflow-x-auto">
            <table className="w-full text-left text-[11px] font-mono tabular-nums">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 px-3 font-medium">Telemetry Stream</th>
                  <th className="py-2 px-2 font-medium text-right">Live</th>
                  <th className="py-2 px-2 font-medium">Target Index</th>
                  <th className="py-2 px-3 font-medium">Sourcetype</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {indexMappings.map((row) => (
                  <tr key={row.id}>
                    <td className="py-2 px-3 text-slate-300">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate max-w-[190px]">{row.label}</span>
                        {row.custom && (
                          <button
                            type="button"
                            onClick={() => handleRemoveCustomMapping(row.id)}
                            aria-label={`Remove ${row.label}`}
                            className="text-slate-500 hover:text-rose-400 cursor-pointer"
                          >
                            <Trash2 className="w-3 h-3" />
                          </button>
                        )}
                      </div>
                    </td>
                    <td className="py-2 px-2 text-right text-slate-400">
                      {liveCountsByCategory[row.categoryKey] ?? 0}
                    </td>
                    <td className="py-1.5 px-2">
                      <input
                        type="text"
                        aria-label={`Splunk index for ${row.label}`}
                        value={row.index}
                        onChange={(e) => handleUpdateMapping(row.id, 'index', e.target.value)}
                        className="w-32 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-emerald-300 focus:outline-none focus:border-emerald-400"
                      />
                    </td>
                    <td className="py-1.5 px-3">
                      <input
                        type="text"
                        aria-label={`Splunk sourcetype for ${row.label}`}
                        value={row.sourcetype}
                        onChange={(e) => handleUpdateMapping(row.id, 'sourcetype', e.target.value)}
                        className="w-40 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-cyan-300 focus:outline-none focus:border-cyan-400"
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Forward Error or Receipt Status */}
        {forwardError && (
          <div
            role="alert"
            className="rounded-lg bg-rose-950/30 border border-rose-800/80 px-3.5 py-2.5 text-xs font-mono text-rose-300"
          >
            {forwardError}
          </div>
        )}

        {lastForwardResult && (
          <div className="rounded-lg bg-slate-950 border border-emerald-800/80 p-3 text-xs font-mono space-y-1.5 tabular-nums">
            <div className="flex flex-wrap items-center justify-between gap-2 text-emerald-400 font-semibold">
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                <span>
                  Forwarded {lastForwardResult.receipt.eventCount} events
                  {lastForwardResult.ackId ? ` · ACK #${lastForwardResult.ackId}` : ''}
                </span>
              </span>
              <span className="text-slate-400 font-normal">
                {lastForwardResult.receipt.dispatchId}
              </span>
            </div>
            {lastForwardResult.tlsVerification && (
              <div className="text-[11px] text-cyan-300 flex flex-wrap items-center gap-x-2.5 gap-y-1">
                <span className="inline-flex items-center gap-1">
                  <ShieldCheck className="w-3 h-3 text-emerald-400" />
                  {lastForwardResult.tlsVerification.tlsVersion}
                </span>
                <span aria-hidden="true">·</span>
                <span>{lastForwardResult.tlsVerification.cipherSuite}</span>
                <span aria-hidden="true">·</span>
                <span className="inline-flex items-center gap-1 text-emerald-300">
                  <KeyRound className="w-3 h-3" />
                  {lastForwardResult.tlsVerification.mtlsEnforced
                    ? `mTLS CN=${lastForwardResult.tlsVerification.clientCertCn}`
                    : 'Server-TLS'}
                </span>
                <span aria-hidden="true">·</span>
                <span className="text-slate-400">
                  {lastForwardResult.tlsVerification.handshakeLatencyMs}ms handshake
                </span>
              </div>
            )}
            <div className="text-[11px] text-slate-400 flex flex-wrap items-center gap-x-3 gap-y-1">
              {Object.entries(lastForwardResult.routedByIndex).map(([idx, cnt]) => (
                <span key={idx}>
                  index=<strong className="text-emerald-300">{idx}</strong> ({cnt})
                </span>
              ))}
            </div>
          </div>
        )}

        {/* Live HEC JSON Envelope Preview */}
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
            <span className="text-slate-400">Live Mapped Splunk HEC Payload</span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleCopyPreview}
                className="text-slate-300 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
              >
                {copiedPayload ? (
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
                onClick={handleDownloadSplunkInputsConf}
                className="text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>inputs.conf (mTLS)</span>
              </button>
              <span className="text-slate-700" aria-hidden="true">·</span>
              <button
                type="button"
                onClick={handleDownloadHecBatch}
                className="text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1 font-semibold whitespace-nowrap cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>Export HEC .json</span>
              </button>
            </div>
          </div>
          <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-[10.5px] font-mono text-slate-300 overflow-x-auto max-h-32 leading-relaxed">
            {serializedHecPreview}
          </pre>
        </div>
      </div>
    </section>
  );
};
