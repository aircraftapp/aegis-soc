import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Download,
  KeyRound,
  Lock,
  RefreshCw,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { formatZuluTime } from '../utils/zuluTime';

type CertExpiryStatus = 'VALID' | 'EXPIRING_SOON' | 'EXPIRED';
type PolicyFilterMode = 'ALL' | 'STRICT' | 'PERMISSIVE' | 'EXPIRING';

interface MicroserviceMtlsPolicy {
  id: string;
  serviceName: string;
  namespace: string;
  domain: string;
  spiffeId: string;
  mtlsEnforced: boolean;
  pqcHybridEnabled: boolean;
  minTlsVersion: 'TLS 1.3' | 'TLS 1.2+';
  issuerCa: string;
  keyAlgorithm: string;
  certSerial: string;
  expiresInHours: number; // <= 0 expired, <= 48 expiring soon, > 48 valid
  autoRotateSvid: boolean;
  lastRotatedZ: string;
}

const INITIAL_MICROSERVICE_POLICIES: MicroserviceMtlsPolicy[] = [
  {
    id: 'ms-keystone',
    serviceName: 'keystone-identity-api',
    namespace: 'openstack-control',
    domain: 'Identity & Token Federation',
    spiffeId: 'spiffe://aegiscore.internal/ns/openstack-control/sa/keystone-api',
    mtlsEnforced: true,
    pqcHybridEnabled: true,
    minTlsVersion: 'TLS 1.3',
    issuerCa: 'SPIRE Local CA (HSM-Backed)',
    keyAlgorithm: 'ECDSA P-384 + X25519MLKEM768',
    certSerial: '4A:91:E2:0B:7C:14',
    expiresInHours: 18,
    autoRotateSvid: true,
    lastRotatedZ: '14:00:00Z',
  },
  {
    id: 'ms-nova',
    serviceName: 'nova-compute-conductor',
    namespace: 'openstack-control',
    domain: 'OpenStack Compute RPC',
    spiffeId: 'spiffe://aegiscore.internal/ns/openstack-control/sa/nova-conductor',
    mtlsEnforced: true,
    pqcHybridEnabled: true,
    minTlsVersion: 'TLS 1.3',
    issuerCa: 'SPIRE Local CA (HSM-Backed)',
    keyAlgorithm: 'Ed25519 + X25519MLKEM768',
    certSerial: '7F:3C:18:90:51:AA',
    expiresInHours: 168,
    autoRotateSvid: true,
    lastRotatedZ: '11:30:00Z',
  },
  {
    id: 'ms-neutron',
    serviceName: 'neutron-ovn-northd',
    namespace: 'sdn-overlay',
    domain: 'OVN NB/SB Chassis Control',
    spiffeId: 'spiffe://aegiscore.internal/ns/sdn-overlay/sa/ovn-northd',
    mtlsEnforced: true,
    pqcHybridEnabled: false,
    minTlsVersion: 'TLS 1.3',
    issuerCa: 'Vault PKI Int-01',
    keyAlgorithm: 'ECDSA P-384',
    certSerial: '22:D8:45:19:EF:03',
    expiresInHours: 6,
    autoRotateSvid: true,
    lastRotatedZ: '08:15:00Z',
  },
  {
    id: 'ms-ceph-rgw',
    serviceName: 'ceph-rgw-s3-gateway',
    namespace: 'ceph-storage',
    domain: 'Object & RBD Storage Edge',
    spiffeId: 'spiffe://aegiscore.internal/ns/ceph-storage/sa/ceph-rgw',
    mtlsEnforced: true,
    pqcHybridEnabled: true,
    minTlsVersion: 'TLS 1.3',
    issuerCa: 'Barbican HSM KMIP CA',
    keyAlgorithm: 'ECDSA P-384 + ML-KEM-768',
    certSerial: '9B:04:6E:C1:88:2D',
    expiresInHours: 432,
    autoRotateSvid: true,
    lastRotatedZ: '06:00:00Z',
  },
  {
    id: 'ms-5g-nrf',
    serviceName: 'telco-5g-nrf-ausf',
    namespace: 'telco-5g-sba',
    domain: '5G Core SBA Signaling',
    spiffeId: 'spiffe://aegiscore.internal/ns/telco-5g-sba/sa/nrf-ausf',
    mtlsEnforced: true,
    pqcHybridEnabled: true,
    minTlsVersion: 'TLS 1.3',
    issuerCa: 'Carrier Root PKI (FIPS 204)',
    keyAlgorithm: 'ML-DSA-65 Hybrid + X25519MLKEM768',
    certSerial: 'C4:77:A0:3F:12:9E',
    expiresInHours: 312,
    autoRotateSvid: true,
    lastRotatedZ: '12:45:00Z',
  },
  {
    id: 'ms-payments',
    serviceName: 'payments-ledger-grpc',
    namespace: 'finops-core',
    domain: 'Core Banking Settlement',
    spiffeId: 'spiffe://aegiscore.internal/ns/finops-core/sa/ledger-grpc',
    mtlsEnforced: true,
    pqcHybridEnabled: true,
    minTlsVersion: 'TLS 1.3',
    issuerCa: 'Vault PKI Int-01',
    keyAlgorithm: 'ECDSA P-384 + X25519MLKEM768',
    certSerial: '19:B5:3D:82:04:71',
    expiresInHours: 640,
    autoRotateSvid: true,
    lastRotatedZ: '09:00:00Z',
  },
  {
    id: 'ms-scada',
    serviceName: 'scada-telemetry-broker',
    namespace: 'industrial-ot',
    domain: 'Purdue L2/L3 OT Proxy',
    spiffeId: 'spiffe://aegiscore.internal/ns/industrial-ot/sa/scada-broker',
    mtlsEnforced: false,
    pqcHybridEnabled: false,
    minTlsVersion: 'TLS 1.2+',
    issuerCa: 'OT Enclave Sub-CA',
    keyAlgorithm: 'RSA-3072 (Migration Queued)',
    certSerial: '8E:12:F0:4B:66:09',
    expiresInHours: -2,
    autoRotateSvid: false,
    lastRotatedZ: 'Legacy Manual',
  },
  {
    id: 'ms-opencti',
    serviceName: 'opencti-threat-ingest',
    namespace: 'secops-intel',
    domain: 'SOC Threat Feed Pipeline',
    spiffeId: 'spiffe://aegiscore.internal/ns/secops-intel/sa/opencti-ingest',
    mtlsEnforced: false,
    pqcHybridEnabled: false,
    minTlsVersion: 'TLS 1.3',
    issuerCa: 'SPIRE Local CA (HSM-Backed)',
    keyAlgorithm: 'Ed25519',
    certSerial: '5D:A3:71:2E:94:C8',
    expiresInHours: 29,
    autoRotateSvid: true,
    lastRotatedZ: '10:20:00Z',
  },
];

function classifyExpiry(hours: number): CertExpiryStatus {
  if (hours <= 0) return 'EXPIRED';
  if (hours <= 48) return 'EXPIRING_SOON';
  return 'VALID';
}

function formatExpiryCountdown(hours: number): string {
  if (hours <= 0) return `Expired ${Math.abs(hours)}h ago`;
  if (hours < 48) return `Expires in ${hours}h`;
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  return `Expires in ${days}d ${remHours}h`;
}

function randomSerial(): string {
  return Array.from({ length: 6 }, () =>
    Math.floor(Math.random() * 256)
      .toString(16)
      .toUpperCase()
      .padStart(2, '0')
  ).join(':');
}

export const ZtnaMtlsEncryptionPolicyPanel: React.FC = () => {
  const [services, setServices] = useState<MicroserviceMtlsPolicy[]>(INITIAL_MICROSERVICE_POLICIES);
  const [filterMode, setFilterMode] = useState<PolicyFilterMode>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [policyNotice, setPolicyNotice] = useState<string | null>(null);

  const summary = useMemo(() => {
    const strictCount = services.filter((s) => s.mtlsEnforced).length;
    const pqcCount = services.filter((s) => s.pqcHybridEnabled).length;
    const expiringCount = services.filter((s) => classifyExpiry(s.expiresInHours) !== 'VALID').length;
    const expiredCount = services.filter((s) => classifyExpiry(s.expiresInHours) === 'EXPIRED').length;
    return { strictCount, pqcCount, expiringCount, expiredCount };
  }, [services]);

  const filteredServices = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return services.filter((svc) => {
      if (filterMode === 'STRICT' && !svc.mtlsEnforced) return false;
      if (filterMode === 'PERMISSIVE' && svc.mtlsEnforced) return false;
      if (filterMode === 'EXPIRING' && classifyExpiry(svc.expiresInHours) === 'VALID') return false;
      if (!q) return true;
      return (
        svc.serviceName.toLowerCase().includes(q) ||
        svc.namespace.toLowerCase().includes(q) ||
        svc.domain.toLowerCase().includes(q) ||
        svc.spiffeId.toLowerCase().includes(q) ||
        svc.issuerCa.toLowerCase().includes(q)
      );
    });
  }, [services, filterMode, searchQuery]);

  const handleToggleMtls = (id: string) => {
    const target = services.find((s) => s.id === id);
    if (!target) return;
    const nextEnforced = !target.mtlsEnforced;
    setServices((prev) =>
      prev.map((s) =>
        s.id === id
          ? {
              ...s,
              mtlsEnforced: nextEnforced,
              minTlsVersion: nextEnforced ? 'TLS 1.3' : s.minTlsVersion,
            }
          : s
      )
    );
    setPolicyNotice(
      `[${formatZuluTime()}] Set ${target.serviceName} mTLS enforcement to ${
        nextEnforced ? 'STRICT (TLS 1.3 + X.509 SVID required)' : 'PERMISSIVE (Audit-only transition mode)'
      }.`
    );
  };

  const handleTogglePqc = (id: string) => {
    const target = services.find((s) => s.id === id);
    if (!target) return;
    const nextPqc = !target.pqcHybridEnabled;
    setServices((prev) =>
      prev.map((s) =>
        s.id === id
          ? {
              ...s,
              pqcHybridEnabled: nextPqc,
              keyAlgorithm: nextPqc
                ? 'ECDSA P-384 + X25519MLKEM768'
                : 'ECDSA P-384 (Classical TLS 1.3)',
            }
          : s
      )
    );
    setPolicyNotice(
      `[${formatZuluTime()}] ${
        nextPqc ? 'Enabled' : 'Disabled'
      } NIST FIPS 203 X25519MLKEM768 hybrid key exchange on ${target.serviceName}.`
    );
  };

  const handleRotateCert = (id: string) => {
    const target = services.find((s) => s.id === id);
    if (!target) return;
    const nowZ = formatZuluTime();
    const nextSerial = randomSerial();
    setServices((prev) =>
      prev.map((s) =>
        s.id === id
          ? {
              ...s,
              expiresInHours: 720, // Fresh 30-day Vault/SPIRE managed certificate
              certSerial: nextSerial,
              autoRotateSvid: true,
              keyAlgorithm: s.pqcHybridEnabled
                ? 'ECDSA P-384 + X25519MLKEM768'
                : 'Ed25519 (TLS 1.3)',
              minTlsVersion: 'TLS 1.3',
              lastRotatedZ: nowZ,
            }
          : s
      )
    );
    setPolicyNotice(
      `[${nowZ}] Rotated X.509 SVID for ${target.serviceName} (Serial ${nextSerial}) — valid for 30d with auto-rotation enabled.`
    );
  };

  const handleRotateAllExpiring = () => {
    const nowZ = formatZuluTime();
    let rotated = 0;
    setServices((prev) =>
      prev.map((s) => {
        if (classifyExpiry(s.expiresInHours) === 'VALID') return s;
        rotated += 1;
        return {
          ...s,
          expiresInHours: 720,
          certSerial: randomSerial(),
          autoRotateSvid: true,
          minTlsVersion: 'TLS 1.3',
          lastRotatedZ: nowZ,
        };
      })
    );
    setPolicyNotice(
      rotated > 0
        ? `[${nowZ}] Issued fresh X.509 SVIDs for ${rotated} expiring/expired microservice certificate${rotated > 1 ? 's' : ''} via SPIRE & Vault PKI.`
        : `[${nowZ}] All microservice certificates are healthy (>48h validity remaining).`
    );
  };

  const handleExportPolicyBundle = () => {
    const bundle = {
      schema: 'AegisCore-ZTNA-mTLS-Policy-v1',
      exportedAt: new Date().toISOString(),
      strictMtlsCount: summary.strictCount,
      pqcHybridCount: summary.pqcCount,
      microservices: services,
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `ztna-mtls-encryption-policy-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="ZTNA mTLS and Encryption Policy Configuration Panel"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className="text-emerald-300 font-semibold tabular-nums">
              {summary.strictCount}/{services.length} Microservices Strict mTLS
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-cyan-300 tabular-nums">
              {summary.pqcCount}/{services.length} PQC Hybrid KEX
            </span>
            <span aria-hidden="true">·</span>
            <span
              className={`tabular-nums font-semibold ${
                summary.expiredCount > 0
                  ? 'text-rose-300'
                  : summary.expiringCount > 0
                  ? 'text-amber-300'
                  : 'text-emerald-300'
              }`}
            >
              {summary.expiringCount > 0
                ? `${summary.expiringCount} Cert${summary.expiringCount > 1 ? 's' : ''} Attention Required`
                : 'All Certificates Healthy'}
            </span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>mTLS &amp; Encryption Policy — Microservice Enforcement &amp; Certificate Expiry</span>
          </h2>
          <p className="text-xs text-slate-400">
            Toggle strict mutual TLS 1.3 and PQC hybrid key exchange per microservice, inspect
            SPIFFE X.509 SVID expiry windows, and trigger zero-downtime certificate rotations.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleRotateAllExpiring}
            disabled={summary.expiringCount === 0}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-400 hover:bg-amber-300 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 font-semibold text-xs transition-colors cursor-pointer disabled:cursor-not-allowed whitespace-nowrap"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>
              {summary.expiringCount > 0
                ? `Rotate Expiring Certs (${summary.expiringCount})`
                : 'All Certs Fresh'}
            </span>
          </button>

          <button
            type="button"
            onClick={handleExportPolicyBundle}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 text-slate-400" />
            <span>Export Policy JSON</span>
          </button>
        </div>
      </div>

      {policyNotice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{policyNotice}</span>
        </div>
      )}

      {/* Filter & Search Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-2.5">
        <div
          role="group"
          aria-label="Filter microservice mTLS policies"
          className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
        >
          {(
            [
              { id: 'ALL', label: `All Services (${services.length})` },
              { id: 'STRICT', label: `Strict mTLS (${summary.strictCount})` },
              {
                id: 'PERMISSIVE',
                label: `Permissive (${services.length - summary.strictCount})`,
              },
              { id: 'EXPIRING', label: `Expiring / Expired (${summary.expiringCount})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilterMode(tab.id)}
              className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                filterMode === tab.id
                  ? 'bg-slate-800 text-cyan-200 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-72">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search microservice, SPIFFE ID, CA..."
            aria-label="Search microservices in mTLS and encryption policy table"
            className="w-full pl-8 pr-3 py-1.5 rounded-md bg-slate-950 border border-slate-800 focus:border-cyan-500/60 focus:outline-none text-xs font-mono text-slate-200 placeholder:text-slate-500"
          />
        </div>
      </div>

      {/* Microservice Enforcement & Certificate Expiry Table */}
      <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-slate-950 text-[11px] font-mono text-slate-400">
            <tr>
              <th className="py-2.5 px-3.5">Microservice &amp; SPIFFE SVID</th>
              <th className="py-2.5 px-3">mTLS Enforcement</th>
              <th className="py-2.5 px-3">PQC Hybrid KEX</th>
              <th className="py-2.5 px-3">Cipher &amp; Issuer CA</th>
              <th className="py-2.5 px-3">Active Certificate Expiry</th>
              <th className="py-2.5 px-3.5 text-right">Rotation</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/75">
            {filteredServices.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-8 px-4 text-center space-y-2">
                  <div className="text-xs text-slate-300">
                    No microservices match the active policy filter.
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setFilterMode('ALL');
                      setSearchQuery('');
                    }}
                    className="px-3 py-1 rounded-md bg-slate-800 hover:bg-slate-700 text-xs font-mono text-cyan-200 cursor-pointer"
                  >
                    Reset Filters
                  </button>
                </td>
              </tr>
            ) : (
              filteredServices.map((svc) => {
                const expiryState = classifyExpiry(svc.expiresInHours);
                return (
                  <tr key={svc.id} className="hover:bg-slate-900/70 transition-colors">
                    <td className="py-3 px-3.5">
                      <div className="font-mono font-semibold text-slate-100">
                        {svc.serviceName}
                      </div>
                      <div className="text-[11px] text-slate-400">
                        {svc.domain} · <span className="font-mono">{svc.namespace}</span>
                      </div>
                      <div className="text-[10.5px] font-mono text-slate-500 mt-0.5 break-all">
                        {svc.spiffeId}
                      </div>
                    </td>

                    <td className="py-3 px-3">
                      <div className="flex items-center gap-2.5">
                        <button
                          type="button"
                          role="switch"
                          aria-checked={svc.mtlsEnforced}
                          aria-label={`Toggle strict mTLS enforcement for ${svc.serviceName}`}
                          onClick={() => handleToggleMtls(svc.id)}
                          className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors cursor-pointer ${
                            svc.mtlsEnforced
                              ? 'bg-emerald-500/30 border-emerald-500/70'
                              : 'bg-slate-800 border-slate-700'
                          }`}
                        >
                          <span
                            className={`inline-block h-3.5 w-3.5 rounded-full transition-transform ${
                              svc.mtlsEnforced
                                ? 'translate-x-4 bg-emerald-300'
                                : 'translate-x-0.5 bg-slate-400'
                            }`}
                          />
                        </button>
                        <div className="font-mono text-[11px]">
                          <div
                            className={
                              svc.mtlsEnforced
                                ? 'text-emerald-300 font-semibold'
                                : 'text-amber-300 font-semibold'
                            }
                          >
                            {svc.mtlsEnforced ? 'STRICT' : 'PERMISSIVE'}
                          </div>
                          <div className="text-[10px] text-slate-500">{svc.minTlsVersion}</div>
                        </div>
                      </div>
                    </td>

                    <td className="py-3 px-3">
                      <button
                        type="button"
                        role="switch"
                        aria-checked={svc.pqcHybridEnabled}
                        aria-label={`Toggle PQC hybrid key exchange for ${svc.serviceName}`}
                        onClick={() => handleTogglePqc(svc.id)}
                        className={`inline-flex items-center gap-1.5 px-2 py-1 rounded-md border font-mono text-[11px] transition-colors cursor-pointer whitespace-nowrap ${
                          svc.pqcHybridEnabled
                            ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                            : 'bg-slate-900 border-slate-700 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        <Lock className="w-3 h-3" />
                        <span>{svc.pqcHybridEnabled ? 'ML-KEM-768 ON' : 'Classical Only'}</span>
                      </button>
                    </td>

                    <td className="py-3 px-3 font-mono text-[11px]">
                      <div className="text-slate-200">{svc.keyAlgorithm}</div>
                      <div className="text-[10.5px] text-slate-500">
                        {svc.issuerCa} · SN {svc.certSerial}
                      </div>
                    </td>

                    <td className="py-3 px-3 font-mono text-[11px] tabular-nums">
                      <div
                        className={`inline-flex items-center gap-1.5 font-semibold ${
                          expiryState === 'EXPIRED'
                            ? 'text-rose-300'
                            : expiryState === 'EXPIRING_SOON'
                            ? 'text-amber-300'
                            : 'text-emerald-300'
                        }`}
                      >
                        {expiryState === 'VALID' ? (
                          <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                        ) : expiryState === 'EXPIRING_SOON' ? (
                          <Clock className="w-3.5 h-3.5 shrink-0" />
                        ) : (
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                        )}
                        <span>{formatExpiryCountdown(svc.expiresInHours)}</span>
                      </div>
                      <div className="text-[10.5px] text-slate-500 mt-0.5">
                        {expiryState === 'EXPIRED'
                          ? 'EXPIRED · Rotate immediately'
                          : expiryState === 'EXPIRING_SOON'
                          ? 'EXPIRING SOON (<48h)'
                          : `VALID · ${svc.autoRotateSvid ? 'Auto-SVID' : 'Manual'}`}
                      </div>
                    </td>

                    <td className="py-3 px-3.5 text-right">
                      <button
                        type="button"
                        onClick={() => handleRotateCert(svc.id)}
                        className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md border font-mono text-[11px] transition-colors cursor-pointer whitespace-nowrap ${
                          expiryState !== 'VALID'
                            ? 'bg-amber-500/20 hover:bg-amber-500/30 border-amber-500/60 text-amber-200 font-semibold'
                            : 'bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-300'
                        }`}
                      >
                        <RefreshCw className="w-3 h-3" />
                        <span>Rotate Cert</span>
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};
