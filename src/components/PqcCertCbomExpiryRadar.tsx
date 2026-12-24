import React, { useMemo, useState } from 'react';
import {
  Radar,
  ShieldAlert,
  ShieldCheck,
  RefreshCw,
  Ticket,
  Download,
  Copy,
  Check,
  AlertTriangle,
  FileDiff,
  Sliders,
} from 'lucide-react';

interface PqcEndpointCertAsset {
  id: string;
  hostname: string;
  service: string;
  currentAlgorithm: string;
  currentKeySize: string;
  certExpiryDays: number;
  migrationYearsX: number;
  dataShelfLifeYearsY: number;
  targetAlgorithm: string;
  targetFips: string;
  ownerTeam: string;
  angleDeg: number;
  isClassical: boolean;
}

const INITIAL_CERT_ASSETS: PqcEndpointCertAsset[] = [
  {
    id: 'CERT-01',
    hostname: 'swift-sepa.clearing.aegiscore.eu:443',
    service: 'SWIFT / SEPA Instant Clearing mTLS',
    currentAlgorithm: 'RSA-2048 + SHA256withRSA',
    currentKeySize: '2048-bit Classical',
    certExpiryDays: 42,
    migrationYearsX: 1.5,
    dataShelfLifeYearsY: 12,
    targetAlgorithm: 'X25519MLKEM1024 + ML-DSA-87',
    targetFips: 'NIST FIPS 203 + FIPS 204',
    ownerTeam: 'Core Banking CryptoOps',
    angleDeg: 35,
    isClassical: true,
  },
  {
    id: 'CERT-02',
    hostname: 'fbsd-vpn-edge01.par.aegiscore.eu:500',
    service: 'FreeBSD IKEv2 Hospital LIMS Tunnel',
    currentAlgorithm: 'ECDH P-256 + ECDSA-P256',
    currentKeySize: '256-bit Classical ECC',
    certExpiryDays: 68,
    migrationYearsX: 1.2,
    dataShelfLifeYearsY: 15,
    targetAlgorithm: 'IKEv2 RFC 9370 ML-KEM-1024 + ML-DSA-65',
    targetFips: 'NIST FIPS 203 + RFC 9370',
    ownerTeam: 'Sovereign BSD NetOps',
    angleDeg: 118,
    isClassical: true,
  },
  {
    id: 'CERT-03',
    hostname: 'scep-ca.hsm.aegiscore.eu:8443',
    service: 'Internal PKI & OT SCEP Root Issuing CA',
    currentAlgorithm: 'RSA-3072 + SHA384withRSA',
    currentKeySize: '3072-bit Classical',
    certExpiryDays: 95,
    migrationYearsX: 2.0,
    dataShelfLifeYearsY: 10,
    targetAlgorithm: 'Composite ML-DSA-87 + SLH-DSA-SHA2-256s',
    targetFips: 'NIST FIPS 204 + FIPS 205',
    ownerTeam: 'PKI & Open-Source HSM Team',
    angleDeg: 204,
    isClassical: true,
  },
  {
    id: 'CERT-04',
    hostname: 'k8s-ingress-api.fra.aegiscore.eu:443',
    service: 'OpenShift External API Gateway',
    currentAlgorithm: 'ECDHE-ECDSA-P384',
    currentKeySize: '384-bit Classical ECC',
    certExpiryDays: 140,
    migrationYearsX: 0.8,
    dataShelfLifeYearsY: 6,
    targetAlgorithm: 'X25519MLKEM768 + ML-DSA-65',
    targetFips: 'NIST FIPS 203 + FIPS 204',
    ownerTeam: 'Platform Mesh SRE',
    angleDeg: 278,
    isClassical: true,
  },
  {
    id: 'CERT-05',
    hostname: 'ot-diode-zrh01.aegiscore.eu:8443',
    service: 'OT/ICS SCADA Optical Diode Gateway',
    currentAlgorithm: 'X25519MLKEM1024 + ML-DSA-87',
    currentKeySize: 'PQC Cat-5 Hybrid',
    certExpiryDays: 310,
    migrationYearsX: 0,
    dataShelfLifeYearsY: 20,
    targetAlgorithm: 'X25519MLKEM1024 + ML-DSA-87',
    targetFips: 'NIST FIPS 203 + FIPS 204',
    ownerTeam: 'OT Defense Engineering',
    angleDeg: 332,
    isClassical: false,
  },
  {
    id: 'CERT-06',
    hostname: 'rdb-pg16-par.scaleway.aegiscore.eu:5432',
    service: 'PostgreSQL 16 Encrypted Forensic Vault',
    currentAlgorithm: 'X25519MLKEM768 + ECDSA-P384',
    currentKeySize: 'Hybrid KEM / Classical Sig',
    certExpiryDays: 185,
    migrationYearsX: 0.5,
    dataShelfLifeYearsY: 8,
    targetAlgorithm: 'X25519MLKEM1024 + ML-DSA-65',
    targetFips: 'NIST FIPS 203 + FIPS 204',
    ownerTeam: 'Forensic DB Reliability',
    angleDeg: 158,
    isClassical: true,
  },
];

interface GeneratedMigrationTicket {
  ticketId: string;
  assetId: string;
  hostname: string;
  priority: 'P1_IMMEDIATE' | 'P2_URGENT' | 'P3_PLANNED';
  moscaDeltaYears: number;
  fromAlgo: string;
  toAlgo: string;
  ownerTeam: string;
  createdAtUtc: string;
  cbomDiff: Record<string, unknown>;
}

export const PqcCertCbomExpiryRadar: React.FC = () => {
  const [quantumHorizonZ, setQuantumHorizonZ] = useState<number>(8);
  const [selectedAssetId, setSelectedAssetId] = useState<string>(INITIAL_CERT_ASSETS[0].id);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [lastScanUtc, setLastScanUtc] = useState<string>(() => new Date().toISOString().slice(11, 19) + ' UTC');
  const [tickets, setTickets] = useState<GeneratedMigrationTicket[]>([]);
  const [copiedTicketId, setCopiedTicketId] = useState<string | null>(null);

  const evaluatedAssets = useMemo(() => {
    return INITIAL_CERT_ASSETS.map((asset) => {
      const xy = Number((asset.migrationYearsX + asset.dataShelfLifeYearsY).toFixed(1));
      const moscaBreachYears = Number((xy - quantumHorizonZ).toFixed(1));
      const riskTier: 'CRITICAL_HNDL' | 'WARNING' | 'QUANTUM_SAFE' = !asset.isClassical
        ? 'QUANTUM_SAFE'
        : moscaBreachYears > 0 || asset.certExpiryDays < 60
          ? 'CRITICAL_HNDL'
          : 'WARNING';
      // Radius on radar: closer to center = higher urgency
      const radiusPx = riskTier === 'CRITICAL_HNDL' ? 42 : riskTier === 'WARNING' ? 78 : 114;
      const rad = (asset.angleDeg * Math.PI) / 180;
      const cx = 150 + Math.cos(rad) * radiusPx;
      const cy = 150 + Math.sin(rad) * radiusPx;
      return { ...asset, xy, moscaBreachYears, riskTier, cx, cy };
    });
  }, [quantumHorizonZ]);

  const selectedAsset = useMemo(
    () => evaluatedAssets.find((a) => a.id === selectedAssetId) ?? evaluatedAssets[0],
    [evaluatedAssets, selectedAssetId]
  );

  const criticalCount = evaluatedAssets.filter((a) => a.riskTier === 'CRITICAL_HNDL').length;
  const warningCount = evaluatedAssets.filter((a) => a.riskTier === 'WARNING').length;
  const safeCount = evaluatedAssets.filter((a) => a.riskTier === 'QUANTUM_SAFE').length;

  const handleRunRadarScan = () => {
    setIsScanning(true);
    window.setTimeout(() => {
      setIsScanning(false);
      setLastScanUtc(new Date().toISOString().slice(11, 19) + ' UTC');
    }, 850);
  };

  const buildCbomDiffForAsset = (asset: (typeof evaluatedAssets)[number]) => ({
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    diffType: 'PQC_MIGRATION_DELTA',
    targetEndpoint: asset.hostname,
    moscaEvaluation: {
      migrationYearsX: asset.migrationYearsX,
      dataShelfLifeYearsY: asset.dataShelfLifeYearsY,
      quantumHorizonZ,
      equation: `${asset.migrationYearsX} + ${asset.dataShelfLifeYearsY} = ${asset.xy} vs Z=${quantumHorizonZ}`,
      hndlBreached: asset.moscaBreachYears > 0,
    },
    removedClassicalAsset: {
      type: 'cryptographic-asset',
      name: asset.currentAlgorithm,
      cryptoProperties: {
        assetType: 'algorithm',
        classicalSecurityLevel: asset.currentKeySize,
        nistQuantumSecurityLevel: 0,
        status: 'DEPRECATED_HNDL_EXPOSED',
      },
    },
    addedPostQuantumAsset: {
      type: 'cryptographic-asset',
      name: asset.targetAlgorithm,
      cryptoProperties: {
        assetType: 'algorithm',
        standard: asset.targetFips,
        nistQuantumSecurityLevel: asset.targetAlgorithm.includes('1024') ? 5 : 3,
        status: 'TARGET_HYBRID_PQC_COMPLIANT',
      },
    },
  });

  const handleGenerateTicket = (asset: (typeof evaluatedAssets)[number]) => {
    const existing = tickets.find((t) => t.assetId === asset.id);
    if (existing) return;
    const ticket: GeneratedMigrationTicket = {
      ticketId: `PQC-MIG-${Math.floor(1000 + Math.random() * 8999)}`,
      assetId: asset.id,
      hostname: asset.hostname,
      priority: asset.riskTier === 'CRITICAL_HNDL' ? 'P1_IMMEDIATE' : 'P2_URGENT',
      moscaDeltaYears: asset.moscaBreachYears,
      fromAlgo: asset.currentAlgorithm,
      toAlgo: asset.targetAlgorithm,
      ownerTeam: asset.ownerTeam,
      createdAtUtc: new Date().toISOString(),
      cbomDiff: buildCbomDiffForAsset(asset),
    };
    setTickets((prev) => [ticket, ...prev]);
  };

  const handleDownloadCbomDiff = (asset: (typeof evaluatedAssets)[number]) => {
    const diffPayload = {
      ticket: tickets.find((t) => t.assetId === asset.id) ?? null,
      cbomDiff: buildCbomDiffForAsset(asset),
    };
    const blob = new Blob([JSON.stringify(diffPayload, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cyclonedx-1.6-cbom-diff-${asset.id.toLowerCase()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const selectedCbomDiff = useMemo(() => buildCbomDiffForAsset(selectedAsset), [selectedAsset, quantumHorizonZ]);

  return (
    <section
      data-testid="pqc-cert-cbom-expiry-radar"
      className="bg-slate-950/90 border border-purple-500/35 rounded-xl overflow-hidden shadow-xl shadow-purple-950/20"
    >
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 bg-gradient-to-r from-purple-950/40 via-slate-950 to-rose-950/25 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Radar className={`w-4 h-4 text-purple-400 ${isScanning ? 'animate-spin' : ''}`} />
            <h3 className="text-sm font-bold uppercase tracking-wide text-slate-100">
              Automated PQC Certificate &amp; CBOM Expiry Radar (Mosca HNDL Horizon)
            </h3>
            <span className="px-2 py-0.5 text-[10px] font-mono font-bold rounded bg-rose-500/15 text-rose-300 border border-rose-500/40">
              {criticalCount} HNDL BREACHED
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Continuously flags classical RSA/ECDSA endpoints breaching Mosca&apos;s X + Y &gt; Z quantum risk horizon and generates ML-KEM / ML-DSA migration tickets with CycloneDX 1.6 CBOM diffs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[11px] font-mono text-slate-400">Last Scan: {lastScanUtc}</span>
          <button
            type="button"
            data-testid="run-pqc-radar-scan-btn"
            onClick={handleRunRadarScan}
            className="px-3 py-1.5 rounded-lg bg-purple-500 hover:bg-purple-400 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isScanning ? 'animate-spin' : ''}`} />
            <span>{isScanning ? 'Scanning TLS/PKI...' : 'Run Live Radar Scan'}</span>
          </button>
        </div>
      </div>

      {/* Main Radar + Endpoint & CBOM Diff Grid */}
      <div className="p-5 grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left: Polar Sweep Radar Visual + Mosca Z-Horizon Control */}
        <div className="lg:col-span-5 space-y-4">
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-purple-300 font-bold flex items-center gap-1.5">
                <Sliders className="w-3.5 h-3.5" />
                <span>CRQC Arrival Horizon (Z)</span>
              </span>
              <span className="text-slate-100 font-bold tabular-nums">{quantumHorizonZ} Years</span>
            </div>
            <input
              type="range"
              min={4}
              max={15}
              step={1}
              value={quantumHorizonZ}
              onChange={(e) => setQuantumHorizonZ(Number(e.target.value))}
              aria-label="Cryptographically Relevant Quantum Computer arrival horizon in years"
              className="w-full accent-purple-500 cursor-pointer"
            />
            <div className="flex justify-between text-[10px] font-mono text-slate-500">
              <span>4 yrs (Accelerated)</span>
              <span>8 yrs (NIST 2034)</span>
              <span>15 yrs (Conservative)</span>
            </div>
          </div>

          {/* Interactive SVG Polar Radar */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 flex flex-col items-center space-y-3">
            <svg
              viewBox="0 0 300 300"
              className="w-full max-w-[290px] h-[290px]"
              role="img"
              aria-label="Mosca HNDL Polar Expiry Radar"
            >
              <defs>
                <radialGradient id="pqcRadarBg" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="#4c0519" stopOpacity="0.45" />
                  <stop offset="45%" stopColor="#451a03" stopOpacity="0.22" />
                  <stop offset="100%" stopColor="#022c22" stopOpacity="0.25" />
                </radialGradient>
              </defs>

              <circle cx="150" cy="150" r="132" fill="url(#pqcRadarBg)" stroke="#334155" strokeWidth="1.5" />
              <circle cx="150" cy="150" r="96" fill="none" stroke="#475569" strokeWidth="1" strokeDasharray="4 4" />
              <circle cx="150" cy="150" r="58" fill="none" stroke="#f43f5e" strokeWidth="1.2" strokeDasharray="4 3" strokeOpacity="0.7" />
              <line x1="150" y1="18" x2="150" y2="282" stroke="#1e293b" strokeWidth="1" />
              <line x1="18" y1="150" x2="282" y2="150" stroke="#1e293b" strokeWidth="1" />

              {/* Rotating Sweep Sector */}
              <g>
                <path
                  d="M 150 150 L 150 18 A 132 132 0 0 1 243 57 Z"
                  fill="#a855f7"
                  fillOpacity="0.16"
                >
                  <animateTransform
                    attributeName="transform"
                    type="rotate"
                    from="0 150 150"
                    to="360 150 150"
                    dur={isScanning ? '1.2s' : '7s'}
                    repeatCount="indefinite"
                  />
                </path>
              </g>

              {/* Ring Labels */}
              <text x="150" y="102" textAnchor="middle" fill="#fda4af" fontSize="8" fontFamily="monospace">
                X+Y &gt; Z BREACH
              </text>
              <text x="150" y="64" textAnchor="middle" fill="#fcd34d" fontSize="8" fontFamily="monospace">
                TRANSITION ZONE
              </text>
              <text x="150" y="30" textAnchor="middle" fill="#6ee7b7" fontSize="8" fontFamily="monospace">
                PQC SAFE
              </text>

              {/* Clickable Endpoint Blips */}
              {evaluatedAssets.map((asset) => {
                const isSelected = asset.id === selectedAsset.id;
                const fill =
                  asset.riskTier === 'CRITICAL_HNDL'
                    ? '#f43f5e'
                    : asset.riskTier === 'WARNING'
                      ? '#f59e0b'
                      : '#10b981';
                return (
                  <g
                    key={asset.id}
                    onClick={() => setSelectedAssetId(asset.id)}
                    style={{ cursor: 'pointer' }}
                  >
                    {asset.riskTier === 'CRITICAL_HNDL' && (
                      <circle cx={asset.cx} cy={asset.cy} r="12" fill={fill} fillOpacity="0.22">
                        <animate attributeName="r" values="7;14;7" dur="2s" repeatCount="indefinite" />
                      </circle>
                    )}
                    <circle
                      cx={asset.cx}
                      cy={asset.cy}
                      r={isSelected ? 7.5 : 5.5}
                      fill={fill}
                      stroke={isSelected ? '#ffffff' : '#0f172a'}
                      strokeWidth={isSelected ? 2 : 1.5}
                    />
                    <text
                      x={asset.cx + 9}
                      y={asset.cy + 3}
                      fill="#e2e8f0"
                      fontSize="8.5"
                      fontFamily="monospace"
                      fontWeight={isSelected ? 'bold' : 'normal'}
                    >
                      {asset.id}
                    </text>
                  </g>
                );
              })}
            </svg>

            <div className="w-full grid grid-cols-3 gap-2 text-center font-mono text-[11px]">
              <div className="p-2 rounded bg-rose-950/35 border border-rose-500/40 text-rose-300">
                <div className="font-bold text-sm tabular-nums">{criticalCount}</div>
                <div className="text-[9px]">HNDL CRITICAL</div>
              </div>
              <div className="p-2 rounded bg-amber-950/35 border border-amber-500/40 text-amber-300">
                <div className="font-bold text-sm tabular-nums">{warningCount}</div>
                <div className="text-[9px]">WARNING</div>
              </div>
              <div className="p-2 rounded bg-emerald-950/35 border border-emerald-500/40 text-emerald-300">
                <div className="font-bold text-sm tabular-nums">{safeCount}</div>
                <div className="text-[9px]">PQC HYBRID</div>
              </div>
            </div>
          </div>
        </div>

        {/* Right: Flagged Endpoints List + Migration Ticket & CycloneDX 1.6 CBOM Diff */}
        <div className="lg:col-span-7 space-y-4">
          {/* Flagged Endpoints Selector Table */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-2.5">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="font-bold text-slate-100">DISCOVERED TLS / PKI ENDPOINTS (CLICK TO INSPECT CBOM DIFF)</span>
              <span className="text-slate-400">Mosca: X + Y &gt; {quantumHorizonZ}y</span>
            </div>

            <div className="space-y-1.5 max-h-52 overflow-y-auto pr-1">
              {evaluatedAssets.map((asset) => {
                const isSelected = asset.id === selectedAsset.id;
                const hasTicket = tickets.some((t) => t.assetId === asset.id);
                return (
                  <div
                    key={asset.id}
                    onClick={() => setSelectedAssetId(asset.id)}
                    className={`p-2.5 rounded-lg border flex flex-wrap items-center justify-between gap-2 cursor-pointer transition-all ${
                      isSelected
                        ? 'bg-purple-950/35 border-purple-400/70'
                        : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex items-center gap-2 text-xs font-mono">
                        <span className="font-bold text-slate-100 truncate">{asset.hostname}</span>
                        <span
                          className={`px-1.5 py-0.5 text-[9px] rounded font-bold ${
                            asset.riskTier === 'CRITICAL_HNDL'
                              ? 'bg-rose-500/20 text-rose-300'
                              : asset.riskTier === 'WARNING'
                                ? 'bg-amber-500/20 text-amber-300'
                                : 'bg-emerald-500/20 text-emerald-300'
                          }`}
                        >
                          {asset.riskTier === 'CRITICAL_HNDL'
                            ? `HNDL +${Math.max(0, asset.moscaBreachYears)}y`
                            : asset.riskTier === 'WARNING'
                              ? `EXP ${asset.certExpiryDays}d`
                              : 'FIPS 203/204 OK'}
                        </span>
                      </div>
                      <div className="text-[10px] font-mono text-slate-400">
                        {asset.currentAlgorithm} → <span className="text-cyan-300">{asset.targetAlgorithm}</span> · Cert expires in{' '}
                        <span className={asset.certExpiryDays < 60 ? 'text-rose-300 font-bold' : 'text-slate-300'}>
                          {asset.certExpiryDays}d
                        </span>
                      </div>
                    </div>

                    {asset.isClassical ? (
                      <button
                        type="button"
                        data-testid={`generate-pqc-ticket-${asset.id}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedAssetId(asset.id);
                          handleGenerateTicket(asset);
                        }}
                        className={`px-2.5 py-1 rounded text-[10px] font-mono font-bold inline-flex items-center gap-1 transition-colors cursor-pointer ${
                          hasTicket
                            ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                            : 'bg-purple-500 hover:bg-purple-400 text-slate-950'
                        }`}
                      >
                        <Ticket className="w-3 h-3" />
                        <span>{hasTicket ? 'Ticket Queued' : 'Create Migration Ticket'}</span>
                      </button>
                    ) : (
                      <span className="text-[10px] font-mono text-emerald-400 inline-flex items-center gap-1">
                        <ShieldCheck className="w-3.5 h-3.5" /> Compliant
                      </span>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* CycloneDX 1.6 CBOM Diff Viewer */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-mono font-bold text-purple-300 flex items-center gap-1.5">
                <FileDiff className="w-4 h-4" />
                <span>CYCLONEDX 1.6 CBOM DIFF · {selectedAsset.hostname}</span>
              </div>

              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => {
                    if (typeof navigator !== 'undefined' && navigator.clipboard) {
                      void navigator.clipboard.writeText(JSON.stringify(selectedCbomDiff, null, 2));
                    }
                    setCopiedTicketId(selectedAsset.id);
                    window.setTimeout(() => setCopiedTicketId(null), 1600);
                  }}
                  className="px-2.5 py-1 rounded bg-slate-950 hover:bg-slate-800 text-slate-200 border border-slate-700 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedTicketId === selectedAsset.id ? (
                    <Check className="w-3 h-3 text-emerald-400" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                  <span>{copiedTicketId === selectedAsset.id ? 'Copied' : 'Copy Diff'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleDownloadCbomDiff(selectedAsset)}
                  className="px-2.5 py-1 rounded bg-purple-500/20 hover:bg-purple-500/30 text-purple-200 border border-purple-500/50 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
                >
                  <Download className="w-3 h-3" />
                  <span>Export CBOM Diff JSON</span>
                </button>
              </div>
            </div>

            {/* Visual Before/After Diff Highlight */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-[11px] font-mono">
              <div className="p-2.5 rounded-lg bg-rose-950/30 border border-rose-500/35 space-y-1">
                <div className="text-rose-300 font-bold flex items-center gap-1">
                  <ShieldAlert className="w-3.5 h-3.5" /> - REMOVED (CLASSICAL)
                </div>
                <div className="text-rose-100">{selectedAsset.currentAlgorithm}</div>
                <div className="text-[10px] text-rose-300/80">
                  NIST Quantum Level: 0 · Mosca X+Y = {selectedAsset.xy}y
                </div>
              </div>
              <div className="p-2.5 rounded-lg bg-emerald-950/30 border border-emerald-500/35 space-y-1">
                <div className="text-emerald-300 font-bold flex items-center gap-1">
                  <ShieldCheck className="w-3.5 h-3.5" /> + ADDED (POST-QUANTUM)
                </div>
                <div className="text-emerald-100">{selectedAsset.targetAlgorithm}</div>
                <div className="text-[10px] text-emerald-300/80">
                  {selectedAsset.targetFips} · Owner: {selectedAsset.ownerTeam}
                </div>
              </div>
            </div>

            <pre className="bg-slate-950 border border-slate-800 rounded-lg p-3 text-[10.5px] font-mono text-purple-200/90 overflow-x-auto max-h-44">
              {JSON.stringify(selectedCbomDiff, null, 2)}
            </pre>

            {tickets.length > 0 && (
              <div className="pt-2 border-t border-slate-800 flex flex-wrap items-center gap-2 text-[11px] font-mono">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                <span className="text-slate-300 font-semibold">Active Migration Tickets ({tickets.length}):</span>
                {tickets.slice(0, 4).map((t) => (
                  <span
                    key={t.ticketId}
                    className="px-2 py-0.5 rounded bg-purple-500/15 border border-purple-500/40 text-purple-200 text-[10px]"
                  >
                    {t.ticketId} · {t.priority} · {t.hostname.split('.')[0]}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
};
