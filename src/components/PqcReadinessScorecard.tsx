import React, { useMemo, useState } from 'react';
import {
  KeyRound,
  ShieldAlert,
  ShieldCheck,
  ArrowUpRight,
  Download,
  CheckCircle2,
  AlertTriangle,
  Terminal,
  Copy,
  Check,
  RefreshCw,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  Cell,
} from 'recharts';
import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { QkdEcosystemConsole } from './QkdEcosystemConsole';
import { PqcQkdResearchWorkbench } from './PqcQkdResearchWorkbench';
import { PqcCertCbomExpiryRadar } from './PqcCertCbomExpiryRadar';

type TunnelComplianceStatus = 'COMPLIANT' | 'TRANSITION' | 'MIGRATION_REQUIRED';

interface EncryptedTunnelAssessment {
  id: string;
  tunnelName: string;
  endpoints: string;
  protocol: string;
  currentKem: string;
  targetKem: string;
  authSignature: string;
  symmetricCipher: string;
  sp800227Category: 'Cat-5 (ML-KEM-1024)' | 'Cat-3 (ML-KEM-768)' | 'Non-Compliant (Classical)';
  hndlShelfLifeYears: number;
  score: number;
  status: TunnelComplianceStatus;
  sp800227Gaps: string[];
  migrationCli: string;
}

const INITIAL_TUNNELS: EncryptedTunnelAssessment[] = [
  {
    id: 'tun-gcf-nap',
    tunnelName: 'Transatlantic Subsea CLS (Guadeloupe <-> NAP Miami)',
    endpoints: 'gp-cls-gcf01 <-> mia-nap-mi1-xdp01',
    protocol: 'IPsec IKEv2 + Hybrid PQC',
    currentKem: 'X25519 + ML-KEM-768 (FIPS 203 Hybrid)',
    targetKem: 'X25519 + ML-KEM-1024',
    authSignature: 'Ed25519 + ML-DSA-65',
    symmetricCipher: 'AES-256-GCM',
    sp800227Category: 'Cat-3 (ML-KEM-768)',
    hndlShelfLifeYears: 15,
    score: 94,
    status: 'COMPLIANT',
    sp800227Gaps: ['Meets NIST SP 800-227 hybrid combiner & ephemeral KEM freshness requirements.'],
    migrationCli:
      'ikev2ctl set tunnel tun-gcf-nap kem=x25519-mlkem1024 auth=mldsa87 rekey=3600s',
  },
  {
    id: 'tun-ot-diode',
    tunnelName: 'OT/ICS SCADA Optical Diode Control Link',
    endpoints: 'zrh-hsm-diode01 <-> scada-l35-collector',
    protocol: 'TLS 1.3 + Hardware HSM',
    currentKem: 'ML-KEM-1024 + P-384 (FIPS 203)',
    targetKem: 'ML-KEM-1024 + P-384',
    authSignature: 'ML-DSA-87 (FIPS 204)',
    symmetricCipher: 'AES-256-GCM',
    sp800227Category: 'Cat-5 (ML-KEM-1024)',
    hndlShelfLifeYears: 25,
    score: 98,
    status: 'COMPLIANT',
    sp800227Gaps: ['Full NIST SP 800-227 Category-5 & ANSSI Defense-in-Depth compliance verified.'],
    migrationCli: 'aegis-diode status --tunnel tun-ot-diode --verify-fips203',
  },
  {
    id: 'tun-scaleway-pg',
    tunnelName: 'Scaleway EU Managed PostgreSQL RDB (fr-par VPC)',
    endpoints: 'aegis-api-par01 <-> scw-rdb-pg16-fr-par',
    protocol: 'PostgreSQL TLS 1.3 (verify-full)',
    currentKem: 'X25519 + ML-KEM-768 (OpenSSL 3.5 PQC)',
    targetKem: 'X25519 + ML-KEM-768',
    authSignature: 'ECDSA P-384 + SCRAM-SHA-256',
    symmetricCipher: 'AES-256-GCM',
    sp800227Category: 'Cat-3 (ML-KEM-768)',
    hndlShelfLifeYears: 10,
    score: 88,
    status: 'COMPLIANT',
    sp800227Gaps: ['KEM compliant with SP 800-227; roadmap ML-DSA certificate chain once RDB CA updates.'],
    migrationCli:
      'psql "host=10.42.0.18 sslmode=verify-full sslrootcert=/etc/ssl/scw-rdb-ca.pem" -c "SHOW ssl_cipher;"',
  },
  {
    id: 'tun-swift-sepa',
    tunnelName: 'SWIFT / SEPA Instant Financial Clearing Gateway',
    endpoints: 'pa-5450-perimeter-core <-> clearing-eu-fra01',
    protocol: 'TLS 1.2 / mTLS Legacy Profile',
    currentKem: 'RSA-2048 Key Transport (Classical)',
    targetKem: 'X25519 + ML-KEM-768 (SP 800-227 Hybrid)',
    authSignature: 'RSA-2048 SHA-256',
    symmetricCipher: 'AES-128-GCM',
    sp800227Category: 'Non-Compliant (Classical)',
    hndlShelfLifeYears: 15,
    score: 26,
    status: 'MIGRATION_REQUIRED',
    sp800227Gaps: [
      'CRITICAL: RSA-2048 key transport lacks forward secrecy and is vulnerable to Harvest-Now-Decrypt-Later (HNDL).',
      'Fails NIST SP 800-227 §4 KEM decapsulation security and 256-bit symmetric quantum margin.',
    ],
    migrationCli:
      'set shared ssl-tls-service-profile Clearing-PQC protocol-settings min-version tls1-3 key-exchange x25519mlkem768\ncommit',
  },
  {
    id: 'tun-fbsd-dummynet',
    tunnelName: 'FreeBSD Core Router -> Blood Bank LIMS Replication',
    endpoints: 'fbsd-router-dummynet <-> lims-paris-hosp01',
    protocol: 'IPsec IKEv2 (Classical DH)',
    currentKem: 'MODP-2048 / ECDH P-256 Only',
    targetKem: 'X25519 + ML-KEM-768 (RFC 9370 Hybrid)',
    authSignature: 'ECDSA P-256',
    symmetricCipher: 'AES-256-CBC',
    sp800227Category: 'Non-Compliant (Classical)',
    hndlShelfLifeYears: 20,
    score: 34,
    status: 'MIGRATION_REQUIRED',
    sp800227Gaps: [
      'CRITICAL: 20-year healthcare patient data shelf-life exposed to HNDL quantum decryption.',
      'Requires RFC 9370 intermediate exchange with FIPS 203 ML-KEM-768 + AEAD AES-256-GCM.',
    ],
    migrationCli:
      'swanctl --load-conns # proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768',
  },
  {
    id: 'tun-satcom-aero',
    tunnelName: 'Aeronautics / Maritime Ka-Band SATCOM Telemetry Link',
    endpoints: 'sat-gw-toulouse <-> aero-fleet-hub',
    protocol: 'WireGuard + Rosenpass / Classical',
    currentKem: 'Curve25519 (No PQC Pre-Shared KEM)',
    targetKem: 'WireGuard + ML-KEM-1024 (Rosenpass PSK)',
    authSignature: 'Ed25519',
    symmetricCipher: 'ChaCha20-Poly1305',
    sp800227Category: 'Non-Compliant (Classical)',
    hndlShelfLifeYears: 15,
    score: 48,
    status: 'MIGRATION_REQUIRED',
    sp800227Gaps: [
      'Symmetric ChaCha20-Poly1305 is 256-bit quantum-safe, but Curve25519 handshake fails SP 800-227.',
      'Enable Rosenpass ML-KEM-1024 hybrid PSK rotation every 120 seconds.',
    ],
    migrationCli:
      'rosenpass exchange-config --interface wg-satcom0 --kem ml-kem-1024 --rekey-interval 120s',
  },
  {
    id: 'tun-obsd-branch',
    tunnelName: 'OpenBSD PF Perimeter -> Regional SOC Branch Mesh',
    endpoints: 'obsd-gw-edge-alpha <-> soc-eu-ams02',
    protocol: 'iked IPsec IKEv2 (Partial Hybrid)',
    currentKem: 'X25519 + ML-KEM-512 (Cat-1 Pilot)',
    targetKem: 'X25519 + ML-KEM-768 (Cat-3 SP 800-227)',
    authSignature: 'Ed25519',
    symmetricCipher: 'AES-256-GCM',
    sp800227Category: 'Cat-3 (ML-KEM-768)',
    hndlShelfLifeYears: 7,
    score: 72,
    status: 'TRANSITION',
    sp800227Gaps: [
      'Pilot uses ML-KEM-512 (Category 1); NIST SP 800-227 & ANSSI recommend Category 3 (ML-KEM-768) minimum for enterprise tunnels.',
    ],
    migrationCli:
      'echo "ikev2 active esp from 10.200.0.0/16 to 10.210.0.0/16 ikesa enc aes-256-gcm group mlkem768-x25519" >> /etc/iked.conf && rcctl reload iked',
  },
];

export const PqcReadinessScorecard: React.FC = () => {
  const [tunnels, setTunnels] = useState<EncryptedTunnelAssessment[]>(INITIAL_TUNNELS);
  const [statusFilter, setStatusFilter] = useState<'ALL' | TunnelComplianceStatus>('ALL');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [selectedCliTunnelId, setSelectedCliTunnelId] = useState<string>(INITIAL_TUNNELS[3].id);

  const summary = useMemo(() => {
    const avgScore = Math.round(
      tunnels.reduce((sum, t) => sum + t.score, 0) / Math.max(1, tunnels.length)
    );
    const compliantCount = tunnels.filter((t) => t.status === 'COMPLIANT').length;
    const transitionCount = tunnels.filter((t) => t.status === 'TRANSITION').length;
    const criticalCount = tunnels.filter((t) => t.status === 'MIGRATION_REQUIRED').length;
    return { avgScore, compliantCount, transitionCount, criticalCount };
  }, [tunnels]);

  const filteredTunnels = useMemo(() => {
    if (statusFilter === 'ALL') return tunnels;
    return tunnels.filter((t) => t.status === statusFilter);
  }, [tunnels, statusFilter]);

  const chartData = useMemo(
    () =>
      tunnels.map((t) => ({
        shortName: t.tunnelName.split('(')[0].trim().slice(0, 22),
        fullName: t.tunnelName,
        score: t.score,
        status: t.status,
      })),
    [tunnels]
  );

  const handleMigrateTunnel = (id: string) => {
    setTunnels((prev) =>
      prev.map((t) => {
        if (t.id !== id) return t;
        const upgradedCat: EncryptedTunnelAssessment['sp800227Category'] =
          t.targetKem.includes('1024') ? 'Cat-5 (ML-KEM-1024)' : 'Cat-3 (ML-KEM-768)';
        return {
          ...t,
          currentKem: t.targetKem,
          authSignature: t.authSignature.includes('ML-DSA')
            ? t.authSignature
            : `${t.authSignature.split(' ')[0]} + ML-DSA-65`,
          symmetricCipher: 'AES-256-GCM',
          sp800227Category: upgradedCat,
          score: t.targetKem.includes('1024') ? 96 : 92,
          status: 'COMPLIANT',
          sp800227Gaps: [
            'Migrated cleanly to NIST SP 800-227 compliant hybrid FIPS 203 ML-KEM + 256-bit AEAD.',
          ],
        };
      })
    );
    setSelectedCliTunnelId(id);
  };

  const handleResetBaseline = () => {
    setTunnels(INITIAL_TUNNELS);
  };

  const handleCopyCli = (id: string, cli: string) => {
    navigator.clipboard.writeText(cli);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const handleExportScorecardPdf = () => {
    const doc = new jsPDF({ orientation: 'landscape', unit: 'pt', format: 'a4' });
    const pageW = doc.internal.pageSize.getWidth();
    const marginX = 36;

    doc.setFillColor(15, 23, 42);
    doc.rect(0, 0, pageW, 70, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(13.5);
    doc.setTextColor(248, 250, 252);
    doc.text('AEGISCORE XDR — NIST SP 800-227 POST-QUANTUM READINESS SCORECARD', marginX, 30);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.5);
    doc.setTextColor(148, 163, 184);
    doc.text(
      `Fleet Readiness Score: ${summary.avgScore}/100  |  Compliant: ${summary.compliantCount}/${tunnels.length}  |  Immediate Migration Required: ${summary.criticalCount}  |  UTC: ${new Date().toISOString().slice(0, 19)}Z`,
      marginX,
      49
    );

    autoTable(doc, {
      startY: 88,
      margin: { left: marginX, right: marginX },
      head: [
        [
          'Encrypted Tunnel',
          'Protocol',
          'Current KEM / Key Exchange',
          'Cipher',
          'HNDL Risk',
          'SP 800-227 Score',
          'Migration Status',
          'Target Algorithm',
        ],
      ],
      body: tunnels.map((t) => [
        t.tunnelName,
        t.protocol,
        t.currentKem,
        t.symmetricCipher,
        `${t.hndlShelfLifeYears} yrs`,
        `${t.score}/100`,
        t.status.replace('_', ' '),
        t.targetKem,
      ]),
      theme: 'grid',
      styles: { fontSize: 7.5, cellPadding: 4.5, textColor: [30, 41, 59] },
      headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252] },
    });

    doc.save(`AegisCore-NIST-SP800-227-PQC-Readiness-${new Date().toISOString().slice(0, 10)}.pdf`);
  };

  const selectedCliTunnel = tunnels.find((t) => t.id === selectedCliTunnelId) || tunnels[0];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div>
          <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
            NIST SP 800-227 (KEM) · FIPS 203 (ML-KEM) · FIPS 204 (ML-DSA) · ANSSI Hybridization
          </div>
          <h1 className="text-2xl font-bold text-slate-100 mt-0.5 flex items-center gap-2.5">
            <KeyRound className="w-6 h-6 text-purple-400 shrink-0" />
            <span>PQC Readiness Scorecard</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            Evaluates the quantum-resistance of every encrypted tunnel across perimeter firewalls, subsea cables, SATCOM links, and sovereign databases against NIST SP 800-227, pinpointing legacy links vulnerable to Harvest-Now-Decrypt-Later (HNDL) interception.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={handleResetBaseline}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-300 transition-colors whitespace-nowrap"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Reset Fleet Audit</span>
          </button>

          <button
            type="button"
            onClick={handleExportScorecardPdf}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-purple-400 hover:bg-purple-300 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export SP 800-227 Audit PDF</span>
          </button>
        </div>
      </div>

      {/* 4-Card Readiness KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Fleet SP 800-227 Score</div>
          <div
            className={`text-2xl font-bold font-mono tabular-nums mt-1 ${
              summary.avgScore >= 80
                ? 'text-emerald-400'
                : summary.avgScore >= 60
                  ? 'text-amber-300'
                  : 'text-rose-400'
            }`}
          >
            {summary.avgScore} / 100
          </div>
          <div className="text-[11px] font-mono text-slate-500 mt-1">
            Compliance Threshold: 80 / 100
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Immediate Migration Required</div>
          <div
            className={`text-2xl font-bold font-mono tabular-nums mt-1 ${
              summary.criticalCount > 0 ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            {summary.criticalCount}
          </div>
          <div className="text-[11px] font-mono text-slate-500 mt-1">
            Classical RSA/ECDH HNDL exposure
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">SP 800-227 Compliant Tunnels</div>
          <div className="text-2xl font-bold font-mono text-emerald-400 tabular-nums mt-1">
            {summary.compliantCount} / {tunnels.length}
          </div>
          <div className="text-[11px] font-mono text-slate-500 mt-1">
            Hybrid ML-KEM-768 / ML-KEM-1024
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-xs text-slate-400">Transition / Pilot Links</div>
          <div className="text-2xl font-bold font-mono text-amber-300 tabular-nums mt-1">
            {summary.transitionCount}
          </div>
          <div className="text-[11px] font-mono text-slate-500 mt-1">
            Upgrade Cat-1 ML-KEM-512 -&gt; Cat-3
          </div>
        </div>
      </div>

      {/* Chart + Selected Migration CLI Panel */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <section className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-sm font-bold text-slate-100">
                Quantum-Resistance Benchmark by Encrypted Tunnel
              </h2>
              <p className="text-[11px] font-mono text-slate-400 mt-0.5">
                Dashed green line marks NIST SP 800-227 minimum readiness threshold (80/100)
              </p>
            </div>
            <div className="flex items-center gap-3 text-[10px] font-mono text-slate-400">
              <span className="text-emerald-400">Compliant</span>
              <span>·</span>
              <span className="text-amber-300">Transition</span>
              <span>·</span>
              <span className="text-rose-400">Immediate Migration</span>
            </div>
          </div>

          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 10, right: 16, left: -12, bottom: 24 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="shortName"
                  tick={{ fill: '#94a3b8', fontSize: 10 }}
                  angle={-16}
                  textAnchor="end"
                  interval={0}
                />
                <YAxis domain={[0, 100]} tick={{ fill: '#94a3b8', fontSize: 10 }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    fontSize: '11px',
                    color: '#f8fafc',
                  }}
                />
                <ReferenceLine
                  y={80}
                  stroke="#34d399"
                  strokeDasharray="4 4"
                  label={{ value: 'SP 800-227 Target (80)', fill: '#34d399', fontSize: 10, position: 'insideTopRight' }}
                />
                <Bar dataKey="score" name="PQC Readiness Score" radius={[4, 4, 0, 0]} barSize={28}>
                  {chartData.map((entry, idx) => (
                    <Cell
                      key={idx}
                      fill={
                        entry.status === 'COMPLIANT'
                          ? '#34d399'
                          : entry.status === 'TRANSITION'
                            ? '#fbbf24'
                            : '#f43f5e'
                      }
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        <section className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between gap-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div>
                <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-cyan-400" />
                  <span>Algorithm Migration Directive</span>
                </h2>
                <p className="text-[11px] font-mono text-slate-400 mt-0.5 truncate">
                  {selectedCliTunnel.tunnelName}
                </p>
              </div>
              <button
                type="button"
                onClick={() => handleCopyCli(selectedCliTunnel.id, selectedCliTunnel.migrationCli)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200"
              >
                {copiedId === selectedCliTunnel.id ? (
                  <Check className="w-3 h-3 text-emerald-400" />
                ) : (
                  <Copy className="w-3 h-3 text-slate-400" />
                )}
                <span>{copiedId === selectedCliTunnel.id ? 'Copied' : 'Copy CLI'}</span>
              </button>
            </div>

            <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] text-cyan-200 overflow-x-auto whitespace-pre-wrap">
              {selectedCliTunnel.migrationCli}
            </pre>

            <div className="space-y-1.5 text-xs">
              <div className="text-[11px] font-mono uppercase text-slate-400">
                NIST SP 800-227 Findings
              </div>
              {selectedCliTunnel.sp800227Gaps.map((gap, idx) => (
                <div
                  key={idx}
                  className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 flex items-start gap-2"
                >
                  {selectedCliTunnel.status === 'COMPLIANT' ? (
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                  ) : (
                    <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0 mt-0.5" />
                  )}
                  <span>{gap}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="text-[11px] font-mono text-slate-500 pt-2 border-t border-slate-800">
            SP 800-227 requires hybrid KEM combiners (X25519 + ML-KEM-768/1024), strict ephemeral key freshness, and 256-bit AEAD ciphers.
          </div>
        </section>
      </div>

      {/* Detailed Encrypted Tunnel Matrix */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-bold text-slate-100">
              Encrypted Tunnel Inventory &amp; Immediate Migration Queue
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Click any tunnel to inspect its CLI directive or trigger an immediate hybrid ML-KEM upgrade
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-xs font-mono">
            {(
              [
                { id: 'ALL', label: `All (${tunnels.length})` },
                { id: 'MIGRATION_REQUIRED', label: `Immediate Migration (${summary.criticalCount})` },
                { id: 'TRANSITION', label: `Transition (${summary.transitionCount})` },
                { id: 'COMPLIANT', label: `Compliant (${summary.compliantCount})` },
              ] as const
            ).map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setStatusFilter(f.id)}
                className={`px-2.5 py-1.5 rounded-lg border transition-colors ${
                  statusFilter === f.id
                    ? 'bg-slate-800 border-slate-600 text-slate-100 font-semibold'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-950 border-b border-slate-800 text-[11px] font-mono uppercase text-slate-400">
                <th className="py-3 px-4">Encrypted Tunnel &amp; Endpoints</th>
                <th className="py-3 px-4">Current KEM / Auth</th>
                <th className="py-3 px-4">Cipher</th>
                <th className="py-3 px-4 text-right">HNDL Shelf-Life</th>
                <th className="py-3 px-4 text-right">SP 800-227 Score</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filteredTunnels.map((t) => (
                <tr
                  key={t.id}
                  onClick={() => setSelectedCliTunnelId(t.id)}
                  className={`cursor-pointer transition-colors ${
                    selectedCliTunnelId === t.id ? 'bg-slate-800/60' : 'hover:bg-slate-800/35'
                  }`}
                >
                  <td className="py-3 px-4">
                    <div className="font-semibold text-slate-100">{t.tunnelName}</div>
                    <div className="text-[11px] font-mono text-slate-500">
                      {t.endpoints} · {t.protocol}
                    </div>
                  </td>
                  <td className="py-3 px-4 font-mono">
                    <div
                      className={
                        t.status === 'MIGRATION_REQUIRED' ? 'text-rose-300 font-semibold' : 'text-slate-200'
                      }
                    >
                      {t.currentKem}
                    </div>
                    <div className="text-[10px] text-slate-500">{t.authSignature}</div>
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-300">{t.symmetricCipher}</td>
                  <td className="py-3 px-4 font-mono text-right text-slate-200 tabular-nums">
                    {t.hndlShelfLifeYears} yrs
                  </td>
                  <td className="py-3 px-4 font-mono text-right font-bold tabular-nums">
                    <span
                      className={
                        t.score >= 80
                          ? 'text-emerald-400'
                          : t.score >= 60
                            ? 'text-amber-300'
                            : 'text-rose-400'
                      }
                    >
                      {t.score}/100
                    </span>
                  </td>
                  <td className="py-3 px-4 font-mono text-[11px]">
                    {t.status === 'COMPLIANT' ? (
                      <span className="text-emerald-400 inline-flex items-center gap-1">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        <span>SP 800-227 READY</span>
                      </span>
                    ) : t.status === 'TRANSITION' ? (
                      <span className="text-amber-300 inline-flex items-center gap-1">
                        <AlertTriangle className="w-3.5 h-3.5" />
                        <span>UPGRADE CAT-3</span>
                      </span>
                    ) : (
                      <span className="text-rose-400 font-semibold inline-flex items-center gap-1">
                        <ShieldAlert className="w-3.5 h-3.5" />
                        <span>MIGRATE NOW</span>
                      </span>
                    )}
                  </td>
                  <td className="py-3 px-4 text-right">
                    {t.status !== 'COMPLIANT' ? (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          handleMigrateTunnel(t.id);
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-purple-400 hover:bg-purple-300 text-slate-950 font-semibold text-[11px] whitespace-nowrap transition-colors"
                      >
                        <ArrowUpRight className="w-3 h-3" />
                        <span>Migrate to ML-KEM</span>
                      </button>
                    ) : (
                      <span className="text-[11px] font-mono text-slate-500">Verified</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Automated PQC Certificate & CycloneDX 1.6 CBOM Expiry Radar (Mosca HNDL Horizon) */}
      <PqcCertCbomExpiryRadar />

      {/* Advanced PQC (FIPS 203-206, HQC, CBOM, Mosca) & QKD Physics Lab */}
      <PqcQkdResearchWorkbench />

      {/* Quantum Key Distribution (QKD) Vendors, Open-Source Stack & ETSI GS QKD 014 Monitor */}
      <QkdEcosystemConsole />
    </div>
  );
};
