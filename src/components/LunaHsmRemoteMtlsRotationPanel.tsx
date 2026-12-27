import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { HsmCipherMechanism, MECHANISM_LABELS } from '../utils/hsmClusterCrypto';

export type LunaRemoteAuthMode = 'MTLS_CLIENT_CERT' | 'TLS_13_BEARER';
export type LunaTlsVersion = 'TLSv1.3' | 'TLSv1.2';

export interface LunaRemotePartitionDto {
  nodeId: string;
  hostname: string;
  site: string;
  jurisdiction: string;
  slotId: string;
  partitionLabel: string;
  haGroup: string;
  keyEpoch: number;
  mechanism: HsmCipherMechanism;
  activeFingerprint: string;
  lastRotatedUtc: string;
  restEndpointPath: string;
}

export interface LunaMtlsCertVerificationDto {
  authenticated: boolean;
  authMode: LunaRemoteAuthMode;
  tlsProtocol: LunaTlsVersion;
  cipherSuite: string;
  clientSubject: string;
  clientIssuer: string;
  serialNumber: string;
  fingerprintSha256: string;
  validFrom: string;
  validTo: string;
  caVerified: boolean;
  source:
    | 'PROXY_VERIFIED_HEADER'
    | 'PEM_X509_VERIFIED'
    | 'SERVER_MTLS_IDENTITY'
    | 'TLS_13_BEARER_SESSION';
}

export interface LunaRemoteRotationReceiptDto {
  rotationId: string;
  timestampUtc: string;
  nodeId: string;
  partitionLabel: string;
  slotId: string;
  previousEpoch: number;
  newEpoch: number;
  mechanism: HsmCipherMechanism;
  previousFingerprint: string;
  newFingerprint: string;
  zeroizedRetiredSlot: boolean;
  transportMode: 'LIVE_LUNA_MTLS_REST' | 'CONTROL_PLANE_MTLS_VERIFIED';
  httpStatus: number;
  latencyMs: number;
  tlsAuth: LunaMtlsCertVerificationDto;
  auditId: string;
  auditSha256Proof: string;
  auditSha512Proof: string;
  cliEquivalent: string;
  message: string;
}

interface LunaMtlsStatusResponse {
  ok: boolean;
  endpointPath: string;
  tlsPolicy: {
    defaultMinVersion: LunaTlsVersion;
    supportedAuthModes: LunaRemoteAuthMode[];
    liveApplianceConfigured: boolean;
    caCertConfigured: boolean;
    clientCertConfigured: boolean;
    clientKeyConfigured: boolean;
    bearerTokenConfigured: boolean;
    serverCertSubject: string | null;
    serverCertFingerprint: string | null;
  };
  partitions: LunaRemotePartitionDto[];
  recentRotations: LunaRemoteRotationReceiptDto[];
  serverTimestamp: string;
}

interface LunaHsmRemoteMtlsRotationPanelProps {
  compact?: boolean;
  onRemoteRotationComplete?: (receipt: LunaRemoteRotationReceiptDto) => void;
}

const FALLBACK_PARTITIONS: LunaRemotePartitionDto[] = [
  {
    nodeId: 'LUNA7-PAR-01',
    hostname: 'luna7-eu-par01.aegiscore.sec',
    site: 'Paris La Défense PA4',
    jurisdiction: 'FR · SecNumCloud',
    slotId: '0x0001',
    partitionLabel: 'LUNA_PQC_ROOT_PAR01',
    haGroup: 'HA-GRP-EU-CORE',
    keyEpoch: 42,
    mechanism: 'CKM_ML_KEM_KEY_PAIR_GEN',
    activeFingerprint: 'sha256:9f84b2c1a04d...7e12c9a4',
    lastRotatedUtc: new Date().toISOString(),
    restEndpointPath: '/api/lunasa/hsms/0/partitions/LUNA_PQC_ROOT_PAR01/objects/rotate',
  },
  {
    nodeId: 'LUNA7-FRA-02',
    hostname: 'luna7-eu-fra02.aegiscore.sec',
    site: 'Frankfurt Interxion FRA14',
    jurisdiction: 'DE · BSI TR-03116',
    slotId: '0x0002',
    partitionLabel: 'LUNA_TLS_EDGE_FRA02',
    haGroup: 'HA-GRP-EU-CORE',
    keyEpoch: 39,
    mechanism: 'CKM_ML_DSA_KEY_PAIR_GEN',
    activeFingerprint: 'sha256:4a17e8f02b9c...3d51a6b2',
    lastRotatedUtc: new Date().toISOString(),
    restEndpointPath: '/api/lunasa/hsms/0/partitions/LUNA_TLS_EDGE_FRA02/objects/rotate',
  },
  {
    nodeId: 'LUNA7-NYC-03',
    hostname: 'luna7-us-nyc03.aegiscore.sec',
    site: 'New York Equinix NY5',
    jurisdiction: 'US · FIPS 140-3 L3',
    slotId: '0x0003',
    partitionLabel: 'LUNA_DNSSEC_NYC03',
    haGroup: 'HA-GRP-US-CORE',
    keyEpoch: 31,
    mechanism: 'CKM_AES_KEY_WRAP_KWP',
    activeFingerprint: 'sha256:c12e77ab89d0...5f08e2c7',
    lastRotatedUtc: new Date().toISOString(),
    restEndpointPath: '/api/lunasa/hsms/0/partitions/LUNA_DNSSEC_NYC03/objects/rotate',
  },
];

export const LunaHsmRemoteMtlsRotationPanel: React.FC<LunaHsmRemoteMtlsRotationPanelProps> = ({
  compact = false,
  onRemoteRotationComplete,
}) => {
  const [statusData, setStatusData] = useState<LunaMtlsStatusResponse | null>(null);
  const [isLoadingStatus, setIsLoadingStatus] = useState<boolean>(false);
  const [selectedPartitionId, setSelectedPartitionId] = useState<string>('LUNA7-PAR-01');
  const [mechanism, setMechanism] = useState<HsmCipherMechanism>('CKM_ML_KEM_KEY_PAIR_GEN');
  const [authMode, setAuthMode] = useState<LunaRemoteAuthMode>('MTLS_CLIENT_CERT');
  const [minTlsVersion, setMinTlsVersion] = useState<LunaTlsVersion>('TLSv1.3');
  const [zeroizeRetiredSlot, setZeroizeRetiredSlot] = useState<boolean>(true);
  const [reason, setReason] = useState<string>('Automated mTLS Partition Key Rotation');
  const [showCertInput, setShowCertInput] = useState<boolean>(false);
  const [publicClientCertPem, setPublicClientCertPem] = useState<string>('');
  const [isRotating, setIsRotating] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [latestReceipt, setLatestReceipt] = useState<LunaRemoteRotationReceiptDto | null>(null);
  const [copiedCurl, setCopiedCurl] = useState<boolean>(false);

  const partitions = statusData?.partitions?.length ? statusData.partitions : FALLBACK_PARTITIONS;
  const recentRotations = statusData?.recentRotations ?? [];

  const fetchStatus = useCallback(async () => {
    setIsLoadingStatus(true);
    try {
      const res = await fetch('/api/hsm/luna7/mtls-status');
      const data = (await res.json()) as LunaMtlsStatusResponse;
      if (res.ok && data?.ok) {
        setStatusData(data);
        if (data.recentRotations?.length && !latestReceipt) {
          setLatestReceipt(data.recentRotations[0]);
        }
      }
    } catch {
      // Keep fallback partition metadata if backend is temporarily unreachable
    } finally {
      setIsLoadingStatus(false);
    }
  }, [latestReceipt]);

  useEffect(() => {
    void fetchStatus();
  }, [fetchStatus]);

  const selectedPartition = useMemo(
    () => partitions.find((p) => p.nodeId === selectedPartitionId) ?? partitions[0],
    [partitions, selectedPartitionId]
  );

  const handleExecuteRemoteRotation = async () => {
    setIsRotating(true);
    setErrorMessage(null);

    if (
      publicClientCertPem.trim() &&
      /PRIVATE KEY/i.test(publicClientCertPem)
    ) {
      setErrorMessage(
        'Refused input: never paste private keys in the browser. Only a public X.509 certificate (-----BEGIN CERTIFICATE-----) may be verified here.'
      );
      setIsRotating(false);
      return;
    }

    try {
      const res = await fetch('/api/hsm/luna7/remote-rotate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          partitionId: selectedPartitionId,
          mechanism,
          authMode,
          minTlsVersion,
          zeroizeRetiredSlot,
          reason: reason.trim() || 'Automated mTLS Partition Key Rotation',
          ...(authMode === 'MTLS_CLIENT_CERT' && publicClientCertPem.trim()
            ? { clientCertPem: publicClientCertPem.trim() }
            : {}),
        }),
      });
      const data = (await res.json()) as {
        ok?: boolean;
        receipt?: LunaRemoteRotationReceiptDto;
        error?: string;
      };

      if (!res.ok || !data?.ok || !data.receipt) {
        setErrorMessage(data?.error || `Remote rotation failed (HTTP ${res.status}).`);
        return;
      }

      setLatestReceipt(data.receipt);
      onRemoteRotationComplete?.(data.receipt);
      await fetchStatus();
    } catch {
      setErrorMessage('Unable to reach POST /api/hsm/luna7/remote-rotate.');
    } finally {
      setIsRotating(false);
    }
  };

  const curlAutomationSnippet = useMemo(() => {
    const tlsFlag = minTlsVersion === 'TLSv1.3' ? '--tlsv1.3' : '--tlsv1.2';
    const payload = JSON.stringify({
      partitionId: selectedPartitionId,
      mechanism,
      authMode,
      minTlsVersion,
      zeroizeRetiredSlot,
      reason: reason.trim() || 'Scheduled CI/CD Partition Rotation',
    });

    if (authMode === 'MTLS_CLIENT_CERT') {
      return [
        `curl -sS ${tlsFlag} -X POST "https://soc.aegiscore.sec/api/hsm/luna7/remote-rotate" \\`,
        `  --cert /etc/aegiscore/pki/luna-operator-client.crt \\`,
        `  --key /etc/aegiscore/pki/luna-operator-client.key \\`,
        `  --cacert /etc/aegiscore/pki/aegiscore-hsm-ca.crt \\`,
        `  -H "Content-Type: application/json" \\`,
        `  -d '${payload}'`,
      ].join('\n');
    }

    return [
      `curl -sS ${tlsFlag} -X POST "https://soc.aegiscore.sec/api/hsm/luna7/remote-rotate" \\`,
      `  --cacert /etc/aegiscore/pki/aegiscore-hsm-ca.crt \\`,
      `  -H "Authorization: Bearer $LUNA_HSM_API_TOKEN" \\`,
      `  -H "Content-Type: application/json" \\`,
      `  -d '${payload}'`,
    ].join('\n');
  }, [authMode, mechanism, minTlsVersion, reason, selectedPartitionId, zeroizeRetiredSlot]);

  return (
    <section
      data-testid="luna-hsm-remote-mtls-rotation-panel"
      className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-cyan-400 shrink-0" />
            <h3 className="text-sm font-semibold text-slate-100">
              Thales Luna HSM-7 Remote Partition Rotation REST API (TLS 1.3 &amp; mTLS)
            </h3>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Automated <code className="text-cyan-300 font-mono">POST /api/hsm/luna7/remote-rotate</code> endpoint with X.509 client certificate verification, optional live hardware mTLS dispatch, and automatic dual SHA-256 / SHA-512 audit chaining.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void fetchStatus()}
            disabled={isLoadingStatus}
            className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-slate-400 ${isLoadingStatus ? 'animate-spin' : ''}`} />
            <span>Refresh TLS Status</span>
          </button>
          <button
            type="button"
            data-testid="execute-remote-luna-mtls-rotation-btn"
            onClick={() => void handleExecuteRemoteRotation()}
            disabled={isRotating}
            className="px-3.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
          >
            <KeyRound className={`w-3.5 h-3.5 ${isRotating ? 'animate-spin' : ''}`} />
            <span>{isRotating ? 'Authenticating & Rotating...' : 'Execute Remote mTLS Rotation'}</span>
          </button>
        </div>
      </div>

      {/* TLS & mTLS Readiness Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border-b border-slate-800 bg-slate-900/40 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 text-xs">
        <div className="px-4 py-3">
          <div className="text-slate-400">REST Endpoint</div>
          <div className="font-mono font-semibold text-cyan-300 mt-0.5 truncate">
            {statusData?.endpointPath ?? '/api/hsm/luna7/remote-rotate'}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 font-mono">
            Min Policy: {statusData?.tlsPolicy.defaultMinVersion ?? 'TLSv1.3'}
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-slate-400">mTLS X.509 Verifier</div>
          <div className="font-mono font-semibold text-emerald-400 mt-0.5">
            Node.js X509Certificate Active
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 font-mono">
            CA Pin: {statusData?.tlsPolicy.caCertConfigured ? 'Configured' : 'Default Sovereign PKI'}
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-slate-400">Hardware Appliance Dispatch</div>
          <div
            className={`font-mono font-semibold mt-0.5 ${
              statusData?.tlsPolicy.liveApplianceConfigured ? 'text-emerald-400' : 'text-slate-200'
            }`}
          >
            {statusData?.tlsPolicy.liveApplianceConfigured
              ? 'Live Luna REST Appliance'
              : 'Control-Plane mTLS Attested'}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 font-mono">
            Client Cert: {statusData?.tlsPolicy.clientCertConfigured ? 'Server PEM Loaded' : 'Managed Identity'}
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-slate-400">Selected Partition Epoch</div>
          <div className="font-mono font-semibold text-slate-100 mt-0.5 tabular-nums">
            {selectedPartition.partitionLabel} · v{selectedPartition.keyEpoch}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 font-mono tabular-nums">
            Slot {selectedPartition.slotId} · {selectedPartition.site}
          </div>
        </div>
      </div>

      {/* Controls Grid */}
      <div className="px-5 py-4 border-b border-slate-800 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <label className="flex flex-col gap-1">
            <span className="text-slate-400 font-medium">Target Luna HSM-7 Partition</span>
            <select
              value={selectedPartitionId}
              onChange={(e) => setSelectedPartitionId(e.target.value)}
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
            >
              {partitions.map((p) => (
                <option key={p.nodeId} value={p.nodeId}>
                  {p.nodeId} · {p.partitionLabel} (v{p.keyEpoch})
                </option>
              ))}
            </select>
          </label>

          <label className="flex flex-col gap-1">
            <span className="text-slate-400 font-medium">PKCS#11 Mechanism</span>
            <select
              value={mechanism}
              onChange={(e) => setMechanism(e.target.value as HsmCipherMechanism)}
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
            >
              {(Object.keys(MECHANISM_LABELS) as HsmCipherMechanism[]).map((mech) => (
                <option key={mech} value={mech}>
                  {MECHANISM_LABELS[mech]}
                </option>
              ))}
            </select>
          </label>

          <label className="flex flex-col gap-1">
            <span className="text-slate-400 font-medium">Authentication Mode</span>
            <select
              value={authMode}
              onChange={(e) => setAuthMode(e.target.value as LunaRemoteAuthMode)}
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="MTLS_CLIENT_CERT">mTLS X.509 Client Certificate</option>
              <option value="TLS_13_BEARER">TLS 1.3 + Server Bearer Token</option>
            </select>
          </label>

          <label className="flex flex-col gap-1">
            <span className="text-slate-400 font-medium">Minimum Transport Policy</span>
            <select
              value={minTlsVersion}
              onChange={(e) => setMinTlsVersion(e.target.value as LunaTlsVersion)}
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="TLSv1.3">TLS 1.3 Strict (AES-256-GCM-SHA384)</option>
              <option value="TLSv1.2">TLS 1.2+ Compatibility (ECDHE-ECDSA)</option>
            </select>
          </label>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs items-end">
          <label className="flex flex-col gap-1 md:col-span-2">
            <span className="text-slate-400 font-medium">Rotation Audit Justification</span>
            <input
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              maxLength={140}
              placeholder="e.g., Scheduled FIPS 140-3 partition epoch rollover"
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
            />
          </label>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setZeroizeRetiredSlot((prev) => !prev)}
              className={`flex-1 px-3 py-2 rounded-lg border text-xs font-mono transition-colors flex items-center justify-between cursor-pointer ${
                zeroizeRetiredSlot
                  ? 'bg-slate-900 border-emerald-800/80 text-emerald-300'
                  : 'bg-slate-900 border-slate-800 text-slate-400'
              }`}
            >
              <span>Zeroize Retired Slot</span>
              <span className="font-semibold">{zeroizeRetiredSlot ? 'ON' : 'OFF'}</span>
            </button>

            {authMode === 'MTLS_CLIENT_CERT' && (
              <button
                type="button"
                onClick={() => setShowCertInput((prev) => !prev)}
                className="px-3 py-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-300 text-xs font-mono whitespace-nowrap shrink-0 cursor-pointer"
              >
                {showCertInput ? 'Hide Cert PEM' : 'Test Public Cert'}
              </button>
            )}
          </div>
        </div>

        {authMode === 'MTLS_CLIENT_CERT' && showCertInput && (
          <div className="space-y-1.5">
            <label className="block text-[11px] font-mono text-slate-400">
              Optional Public X.509 Client Certificate PEM (-----BEGIN CERTIFICATE----- only — never paste private keys)
            </label>
            <textarea
              rows={4}
              value={publicClientCertPem}
              onChange={(e) => setPublicClientCertPem(e.target.value)}
              placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
              className="w-full bg-slate-900 border border-slate-800 rounded-lg p-3 text-[11px] font-mono text-cyan-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500"
            />
          </div>
        )}

        {errorMessage && (
          <div
            role="alert"
            className="px-3.5 py-2.5 rounded-lg border border-rose-800/80 bg-rose-950/40 text-rose-200 text-xs font-mono flex items-center gap-2"
          >
            <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
            <span>{errorMessage}</span>
          </div>
        )}

        {latestReceipt && (
          <div
            role="status"
            data-testid="luna-remote-rotation-receipt"
            className="rounded-lg border border-emerald-800/80 bg-slate-900/70 p-3.5 space-y-2 text-xs font-mono"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-emerald-300 font-semibold">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>
                  {latestReceipt.rotationId} · {latestReceipt.partitionLabel} v{latestReceipt.previousEpoch} → v{latestReceipt.newEpoch}
                </span>
              </div>
              <div className="text-slate-400 tabular-nums">
                HTTP {latestReceipt.httpStatus} · {latestReceipt.latencyMs}ms · {latestReceipt.tlsAuth.tlsProtocol} ({latestReceipt.tlsAuth.cipherSuite})
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-x-4 gap-y-1 text-[11px] text-slate-300">
              <div className="truncate" title={latestReceipt.tlsAuth.clientSubject}>
                Client Cert Subject: <span className="text-cyan-300">{latestReceipt.tlsAuth.clientSubject}</span>
              </div>
              <div className="truncate" title={latestReceipt.tlsAuth.fingerprintSha256}>
                Cert SHA-256: <span className="text-cyan-300">{latestReceipt.tlsAuth.fingerprintSha256}</span>
              </div>
              <div className="truncate" title={latestReceipt.auditSha256Proof}>
                Audit Chain ({latestReceipt.auditId}) SHA-256:{' '}
                <span className="text-emerald-300">{latestReceipt.auditSha256Proof.slice(0, 24)}…</span>
              </div>
              <div className="truncate" title={latestReceipt.auditSha512Proof}>
                Audit Chain SHA-512:{' '}
                <span className="text-fuchsia-300">{latestReceipt.auditSha512Proof.slice(0, 24)}…</span>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Automation cURL Reference + Recent API Receipts */}
      {!compact && (
        <div className="px-5 py-4 space-y-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span>Automated REST API Invocation ({authMode === 'MTLS_CLIENT_CERT' ? 'mTLS Client Cert' : 'TLS 1.3 Bearer'})</span>
              </div>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard?.writeText(curlAutomationSnippet);
                  setCopiedCurl(true);
                  setTimeout(() => setCopiedCurl(false), 2000);
                }}
                className="px-2.5 py-1 rounded-md border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-[11px] font-mono inline-flex items-center gap-1 whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copiedCurl ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                <span>{copiedCurl ? 'Copied cURL' : 'Copy cURL'}</span>
              </button>
            </div>
            <pre className="rounded-lg border border-slate-800 bg-slate-900/70 p-3 text-[11px] font-mono text-cyan-200 overflow-x-auto leading-relaxed">
              {curlAutomationSnippet}
            </pre>
          </div>

          {recentRotations.length > 0 && (
            <div className="space-y-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span>Recent Remote REST Rotations ({recentRotations.length})</span>
              </div>
              <div className="overflow-x-auto border border-slate-800 rounded-lg">
                <table className="w-full text-left border-collapse text-[11px] font-mono">
                  <thead>
                    <tr className="border-b border-slate-800 bg-slate-900/70 text-slate-400">
                      <th className="py-2 px-3">UTC</th>
                      <th className="py-2 px-3">Partition</th>
                      <th className="py-2 px-3">Epoch</th>
                      <th className="py-2 px-3">TLS / Auth</th>
                      <th className="py-2 px-3">Audit ID</th>
                      <th className="py-2 px-3 text-right">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {recentRotations.slice(0, 6).map((item) => (
                      <tr key={item.rotationId} className="hover:bg-slate-900/50">
                        <td className="py-2 px-3 text-slate-400 tabular-nums whitespace-nowrap">
                          {item.timestampUtc.replace('T', ' ').slice(0, 19)}
                        </td>
                        <td className="py-2 px-3 text-slate-200 whitespace-nowrap">
                          {item.partitionLabel}
                        </td>
                        <td className="py-2 px-3 text-cyan-300 tabular-nums whitespace-nowrap">
                          v{item.previousEpoch} → v{item.newEpoch}
                        </td>
                        <td className="py-2 px-3 text-slate-300 whitespace-nowrap">
                          {item.tlsAuth.tlsProtocol} · {item.tlsAuth.authMode === 'MTLS_CLIENT_CERT' ? 'mTLS X.509' : 'Bearer'}
                        </td>
                        <td className="py-2 px-3 text-emerald-300 whitespace-nowrap">
                          {item.auditId}
                        </td>
                        <td className="py-2 px-3 text-right text-emerald-400 font-semibold tabular-nums whitespace-nowrap">
                          HTTP {item.httpStatus} · {item.latencyMs}ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
};

export default LunaHsmRemoteMtlsRotationPanel;
