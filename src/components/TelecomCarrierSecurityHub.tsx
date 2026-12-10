import React, { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Download,
  FileJson,
  FileSpreadsheet,
  Globe,
  KeyRound,
  Layers,
  Lock,
  Radio,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { EdrSensor, FirewallNode, TelemetryEvent } from '../types/security';
import {
  DDOS_SCRUBBING_SERIES,
  FiveGSliceItem,
  GLOBAL_CARRIER_PROFILES,
  INITIAL_5G_SLICES,
  INITIAL_CAMARA_APIS,
  INITIAL_LI_ASSETS,
  INITIAL_ORAN_NESAS_COMPONENTS,
  INITIAL_SIGNALING_EVENTS,
  LawfulInterceptAsset,
  OranNesasComponent,
  SignalingEventItem,
  TelecomRegion,
} from '../data/telecomCarrierData';
import type { AppNavTab } from './TopNav';

interface TelecomCarrierSecurityHubProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents: TelemetryEvent[];
  onNavigateTab?: (tab: AppNavTab) => void;
}

type TelecomSubTab =
  | 'overview_carriers'
  | '5g_sba_slicing'
  | 'signaling_fw'
  | 'lawful_intercept'
  | 'camara_ddos'
  | 'oran_nesas_tmf';

function escapeCsvCell(value: string | number | boolean | null | undefined): string {
  const raw = value == null ? '' : String(value);
  const sanitized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\n\r]/.test(sanitized)) {
    return `"${sanitized.replace(/"/g, '""')}"`;
  }
  return sanitized;
}

export const TelecomCarrierSecurityHub: React.FC<TelecomCarrierSecurityHubProps> = ({
  firewalls,
  edrSensors,
  telemetryEvents,
  onNavigateTab,
}) => {
  const [activeSubTab, setActiveSubTab] = useState<TelecomSubTab>('overview_carriers');
  const [regionFilter, setRegionFilter] = useState<'ALL' | TelecomRegion>('ALL');
  const [selectedCarrierId, setSelectedCarrierId] = useState<string>(GLOBAL_CARRIER_PROFILES[0].id);

  // Live interactive operational states
  const [slices, setSlices] = useState<FiveGSliceItem[]>(INITIAL_5G_SLICES);
  const [signalingEvents, setSignalingEvents] = useState<SignalingEventItem[]>(INITIAL_SIGNALING_EVENTS);
  const [protocolFilter, setProtocolFilter] = useState<'ALL' | SignalingEventItem['protocol']>('ALL');
  const [liAssets, setLiAssets] = useState<LawfulInterceptAsset[]>(INITIAL_LI_ASSETS);
  const [oranComponents, setOranComponents] = useState<OranNesasComponent[]>(INITIAL_ORAN_NESAS_COMPONENTS);
  const [flowspecActive, setFlowspecActive] = useState<boolean>(true);
  const [simSwapStrictMode, setSimSwapStrictMode] = useState<boolean>(true);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const filteredCarriers = useMemo(() => {
    if (regionFilter === 'ALL') return GLOBAL_CARRIER_PROFILES;
    return GLOBAL_CARRIER_PROFILES.filter((c) => c.region === regionFilter);
  }, [regionFilter]);

  const selectedCarrier = useMemo(
    () =>
      GLOBAL_CARRIER_PROFILES.find((c) => c.id === selectedCarrierId) || GLOBAL_CARRIER_PROFILES[0],
    [selectedCarrierId]
  );

  const filteredSignaling = useMemo(() => {
    if (protocolFilter === 'ALL') return signalingEvents;
    return signalingEvents.filter((e) => e.protocol === protocolFilter);
  }, [signalingEvents, protocolFilter]);

  const summaryStats = useMemo(() => {
    const isolatedSlices = slices.filter((s) => s.isolationState === 'ISOLATED').length;
    const totalSliceGbps = Number(
      slices.reduce((acc, s) => acc + s.throughputGbps, 0).toFixed(1)
    );
    const activeSignalingAlerts = signalingEvents.filter((e) => e.status === 'DETECTED').length;
    const blockedSignaling = signalingEvents.filter((e) => e.status === 'BLOCKED').length;
    const liExposureAlerts = liAssets.filter(
      (a) => a.adminPlaneIsolation === 'SHADOW_SESSION_ALERT' || a.warrantHashStatus === 'TAMPER_ALERT'
    ).length;
    const verifiedOran = oranComponents.filter((c) => c.complianceState === 'VERIFIED').length;
    const camaraFraud24h = INITIAL_CAMARA_APIS.reduce((acc, a) => acc + a.fraudBlocked24h, 0);
    return {
      isolatedSlices,
      totalSliceGbps,
      activeSignalingAlerts,
      blockedSignaling,
      liExposureAlerts,
      verifiedOran,
      camaraFraud24h,
    };
  }, [slices, signalingEvents, liAssets, oranComponents]);

  // Interactive handlers
  const handleEnforceSliceIsolation = (sliceId: string) => {
    setSlices((prev) =>
      prev.map((s) =>
        s.id === sliceId
          ? {
              ...s,
              isolationState: 'ISOLATED',
              mtlsOauth2Status: 'ENFORCED',
              suciConcealment: 'ACTIVE',
            }
          : s
      )
    );
    setStatusNotice(
      `Enforced strict 5G SA slice isolation, SUCI concealment, and OAuth2/mTLS NRF rotation on ${sliceId}.`
    );
  };

  const handleRotateAllSbaKeys = () => {
    setSlices((prev) =>
      prev.map((s) => ({
        ...s,
        mtlsOauth2Status: 'ENFORCED',
      }))
    );
    setStatusNotice(
      'Rotated 5G SBA NRF OAuth2 signing certificates and SEPP N32-c/N32-f hybrid ML-KEM-768 keys across all slices.'
    );
  };

  const handleSignalingAction = (
    eventId: string,
    nextStatus: SignalingEventItem['status']
  ) => {
    const target = signalingEvents.find((e) => e.id === eventId);
    setSignalingEvents((prev) =>
      prev.map((e) => (e.id === eventId ? { ...e, status: nextStatus } : e))
    );
    if (target) {
      setStatusNotice(
        `${nextStatus === 'BLOCKED' ? 'Blocked' : 'Rate-limited'} ${target.protocol} vector ${target.id} from ${target.sourcePlmn} at ${target.interfaceRef}.`
      );
    }
  };

  const handleLockLiPlane = (assetId: string) => {
    const nowUtc = new Date().toISOString();
    setLiAssets((prev) =>
      prev.map((a) =>
        a.id === assetId
          ? {
              ...a,
              warrantHashStatus: 'VERIFIED',
              adminPlaneIsolation: 'AIRGAPPED_OOB',
              lastAuditUtc: nowUtc,
              telemetrySummary:
                'Shadow SSH jump session quarantined · OOB PAW hardware-key lock engaged · Immutable forensic snapshot sealed.',
            }
          : a
      )
    );
    setStatusNotice(
      `Salt Typhoon containment executed on ${assetId}: shadow management session terminated and Lawful Intercept mediation plane locked to OOB PAW.`
    );
  };

  const handleVerifyOranComponent = (compId: string) => {
    setOranComponents((prev) =>
      prev.map((c) =>
        c.id === compId
          ? {
              ...c,
              complianceState: 'VERIFIED',
              detail:
                'O-RAN WG11 least-privilege O1 RBAC applied · CycloneDX SBOM patched & eBPF runtime hash attested.',
            }
          : c
      )
    );
    setStatusNotice(
      `Attested ${compId} against O-RAN WG11, GSMA NESAS/SCAS, and eBPF runtime integrity baseline.`
    );
  };

  const handleExportDossier = (format: 'csv' | 'json') => {
    const generatedAt = new Date().toISOString();
    const dateSlug = generatedAt.slice(0, 10);

    if (format === 'json') {
      const payload = {
        module: 'AegisCore Telecom Carrier Security & Resilience Hub',
        generatedAtUtc: generatedAt,
        selectedCarrierBenchmark: selectedCarrier.name,
        fleetContext: {
          firewallsOnline: firewalls.filter((f) => f.status !== 'degraded').length,
          edrSensorsTotal: edrSensors.length,
          liveTelemetrySignals: telemetryEvents.length,
        },
        bgpFlowspecScrubbingActive: flowspecActive,
        camaraSimSwapStrictMode: simSwapStrictMode,
        fiveGSlices: slices,
        signalingFirewallLedger: signalingEvents,
        lawfulInterceptVault: liAssets,
        camaraOpenGatewayApis: INITIAL_CAMARA_APIS,
        oranNesasTmForumComponents: oranComponents,
      };
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegiscore-telecom-carrier-soc-${dateSlug}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setStatusNotice(`Exported aegiscore-telecom-carrier-soc-${dateSlug}.json.`);
      return;
    }

    const lines: string[] = [];
    lines.push(
      ['RECORD_TYPE', 'ID', 'CATEGORY', 'TARGET_OR_INTERFACE', 'DETAIL', 'STATUS']
        .map(escapeCsvCell)
        .join(',')
    );
    slices.forEach((s) =>
      lines.push(
        ['5G_SLICE', s.id, s.sst, s.upfCluster, `${s.name} · ${s.seppPolicy}`, s.isolationState]
          .map(escapeCsvCell)
          .join(',')
      )
    );
    signalingEvents.forEach((e) =>
      lines.push(
        ['SIGNALING_FW', e.id, e.protocol, e.interfaceRef, `${e.attackVector} (${e.sourcePlmn})`, e.status]
          .map(escapeCsvCell)
          .join(',')
      )
    );
    liAssets.forEach((a) =>
      lines.push(
        ['LAWFUL_INTERCEPT', a.id, a.standard, a.nodeName, a.telemetrySummary, a.adminPlaneIsolation]
          .map(escapeCsvCell)
          .join(',')
      )
    );
    oranComponents.forEach((c) =>
      lines.push(
        ['ORAN_NESAS_TMF', c.id, c.layer, c.componentName, `${c.assuranceStandard} · ${c.detail}`, c.complianceState]
          .map(escapeCsvCell)
          .join(',')
      )
    );

    const csv = `\uFEFF${lines.join('\r\n')}`;
    const fileName = `aegiscore-telecom-carrier-soc-${dateSlug}.csv`;
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    a.click();
    URL.revokeObjectURL(url);
    setStatusNotice(`Exported ${fileName} (5G Slices, Signaling FW, Lawful Intercept Vault & O-RAN/NESAS).`);
  };

  return (
    <div className="space-y-6 font-sans">
      {/* Executive Telecom Carrier SOC Header */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span className="text-cyan-300 font-semibold">
                Tier-1 Telecom Carrier Security Operations Center
              </span>
              <span aria-hidden="true">·</span>
              <span>5G SA SBA · SS7/Diameter/GTP · Salt Typhoon LI Vault · CAMARA · O-RAN WG11</span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">12 Global Operator Blueprints</span>
            </div>

            <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2">
              <Radio className="w-5 h-5 text-cyan-400 shrink-0" />
              <span>Telecom Carrier SOC &amp; 5G Core Resilience Command Hub</span>
            </h1>

            <p className="text-xs sm:text-sm text-slate-400 max-w-4xl leading-relaxed">
              Engineered for global MNOs and Tier-1 carriers (Orange, Deutsche Telekom, Vodafone, Telefónica, BT, AT&amp;T, Verizon, T-Mobile, NTT, Singtel, Airtel/Jio, e&amp;/stc) — unifying 5G network slicing isolation, signaling firewalls, Lawful Intercept hardening, GSMA Open Gateway anti-fraud APIs, terabit BGP Flowspec scrubbing, and O-RAN / GSMA NESAS assurance.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-xs shrink-0">
            <button
              type="button"
              onClick={() => handleExportDossier('csv')}
              className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-emerald-700/60 text-emerald-200 font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400" />
              <span>Export Carrier CSV</span>
            </button>

            <button
              type="button"
              onClick={() => handleExportDossier('json')}
              className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileJson className="w-3.5 h-3.5 text-cyan-400" />
              <span>Export JSON</span>
            </button>

            {onNavigateTab && (
              <button
                type="button"
                onClick={() => onNavigateTab('infra_status')}
                className="px-3 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <span>Subsea &amp; SATCOM Map</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>

        {/* 5 Carrier KPI Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 font-mono">
          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">5G SA Slices Isolated</span>
            <div className="text-xl font-bold text-emerald-400 mt-0.5 tabular-nums">
              {summaryStats.isolatedSlices}/{slices.length}
            </div>
            <span className="text-[11px] text-slate-400 tabular-nums">
              {summaryStats.totalSliceGbps} Gbps UPF Plane
            </span>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Signaling FW (SS7/Diam/GTP)</span>
            <div
              className={`text-xl font-bold mt-0.5 tabular-nums ${
                summaryStats.activeSignalingAlerts > 0 ? 'text-amber-300' : 'text-emerald-400'
              }`}
            >
              {summaryStats.activeSignalingAlerts} Active / {summaryStats.blockedSignaling} Blocked
            </div>
            <span className="text-[11px] text-slate-400">
              STP · DRA · GRX/IPX · SEPP
            </span>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Lawful Intercept Vault</span>
            <div
              className={`text-xl font-bold mt-0.5 tabular-nums ${
                summaryStats.liExposureAlerts > 0 ? 'text-rose-400' : 'text-emerald-400'
              }`}
            >
              {summaryStats.liExposureAlerts === 0 ? 'LOCKED' : `${summaryStats.liExposureAlerts} Alert`}
            </div>
            <span className="text-[11px] text-slate-400">
              Salt Typhoon / PAW Guard
            </span>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">CAMARA SIM-Swap Shield</span>
            <div className="text-xl font-bold text-cyan-300 mt-0.5 tabular-nums">
              {summaryStats.camaraFraud24h.toLocaleString()} Blocked
            </div>
            <span className="text-[11px] text-slate-400">
              GSMA Open Gateway · 24h
            </span>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">O-RAN WG11 &amp; NESAS</span>
            <div className="text-xl font-bold text-emerald-400 mt-0.5 tabular-nums">
              {summaryStats.verifiedOran}/{oranComponents.length} Verified
            </div>
            <span className="text-[11px] text-slate-400">
              Flowspec {flowspecActive ? 'Active' : 'Standby'}
            </span>
          </div>
        </div>

        {statusNotice && (
          <div className="px-3.5 py-2 rounded-lg bg-emerald-950/50 border border-emerald-800 text-emerald-200 text-xs font-mono flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{statusNotice}</span>
            </span>
            <button
              type="button"
              onClick={() => setStatusNotice(null)}
              className="text-emerald-400 hover:text-emerald-200 text-[11px] cursor-pointer"
            >
              Dismiss
            </button>
          </div>
        )}
      </div>

      {/* Sub-Navigation Bar */}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-slate-800 pb-3 text-xs font-mono">
        {(
          [
            ['overview_carriers', 'Global Carrier Blueprints (12)', Globe],
            ['5g_sba_slicing', '5G SA SBA & Network Slicing', Layers],
            ['signaling_fw', `Signaling Firewall (${summaryStats.activeSignalingAlerts})`, ShieldAlert],
            ['lawful_intercept', `Salt Typhoon & LI Vault (${summaryStats.liExposureAlerts})`, Lock],
            ['camara_ddos', 'CAMARA Anti-Fraud & DDoS Scrubbing', Zap],
            ['oran_nesas_tmf', 'O-RAN WG11 · NESAS · TM Forum · DAS', Cpu],
          ] as const
        ).map(([id, label, Icon]) => (
          <button
            key={id}
            type="button"
            onClick={() => setActiveSubTab(id)}
            className={`px-3 py-2 rounded-lg font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
              activeSubTab === id
                ? 'bg-cyan-400 text-slate-950 font-bold'
                : 'text-slate-400 hover:text-slate-100 hover:bg-slate-900'
            }`}
          >
            <Icon className="w-3.5 h-3.5 shrink-0" />
            <span>{label}</span>
          </button>
        ))}
      </div>

      {/* TAB 1: GLOBAL TELECOM CARRIER BENCHMARK MATRIX */}
      {activeSubTab === 'overview_carriers' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div>
                <h2 className="text-sm font-bold text-slate-100">
                  Global Tier-1 Telecom Operator Profiles
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Select any carrier to inspect its regulatory mandates, core stack, and top CISO security requirements.
                </p>
              </div>
              <div className="inline-flex p-0.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] shrink-0">
                {(
                  [
                    ['ALL', 'All (12)'],
                    ['EUROPE', 'EU/UK'],
                    ['NORTH_AMERICA', 'US'],
                    ['APAC', 'APAC'],
                    ['MENA', 'MENA'],
                  ] as const
                ).map(([reg, label]) => (
                  <button
                    key={reg}
                    type="button"
                    onClick={() => setRegionFilter(reg)}
                    className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      regionFilter === reg
                        ? 'bg-slate-800 text-cyan-300 font-bold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {filteredCarriers.map((carrier) => {
                const isSelected = carrier.id === selectedCarrier.id;
                return (
                  <button
                    key={carrier.id}
                    type="button"
                    onClick={() => setSelectedCarrierId(carrier.id)}
                    className={`text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                      isSelected
                        ? 'bg-cyan-950/35 border-cyan-500/70'
                        : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-bold text-slate-100">{carrier.name}</span>
                      <span className="text-[10.5px] font-mono text-cyan-300 whitespace-nowrap">
                        {carrier.hqCountry}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 mt-1">
                      {carrier.subscribersLabel}
                    </div>
                    <div className="text-[11px] text-slate-300 mt-1.5 line-clamp-2">
                      {carrier.coreArchitecture}
                    </div>
                    <div className="text-[10.5px] font-mono text-emerald-300/90 mt-2 truncate">
                      {carrier.regulatoryMandates.join(' · ')}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Right Detail Blueprint for Selected Carrier */}
          <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="pb-3 border-b border-slate-800">
              <div className="text-xs font-mono text-cyan-300">
                {selectedCarrier.tier} · {selectedCarrier.hqCountry}
              </div>
              <h2 className="text-lg font-bold text-slate-100 mt-0.5">
                {selectedCarrier.name} — CISO Security Blueprint
              </h2>
              <div className="text-xs font-mono text-slate-400 mt-1">
                {selectedCarrier.subscribersLabel}
              </div>
            </div>

            <div className="space-y-3 text-xs">
              <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                <div className="text-[10.5px] font-mono uppercase text-slate-500">
                  Core Network &amp; Transport Architecture
                </div>
                <div className="text-slate-200 font-medium">{selectedCarrier.coreArchitecture}</div>
              </div>

              <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5">
                <div className="text-[10.5px] font-mono uppercase text-slate-500">
                  Mandatory Regulatory &amp; Compliance Scope
                </div>
                <div className="font-mono text-emerald-300">
                  {selectedCarrier.regulatoryMandates.join(' · ')}
                </div>
                <div className="text-[11px] font-mono text-slate-400">
                  Standards: {selectedCarrier.preferredStandards}
                </div>
              </div>

              <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                <div className="text-[10.5px] font-mono uppercase text-slate-500">
                  Top Desired Telecom SOC Capabilities
                </div>
                <ul className="space-y-2 text-slate-200">
                  {selectedCarrier.topSecurityPriorities.map((prio, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                      <span>{prio}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            <div className="pt-2 flex flex-wrap items-center gap-2 font-mono text-xs">
              <button
                type="button"
                onClick={() => setActiveSubTab(selectedCarrier.keyFocusTab)}
                className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold inline-flex items-center gap-1.5 transition-colors cursor-pointer"
              >
                <span>Open Primary Control Plane</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>

              {onNavigateTab && (
                <button
                  type="button"
                  onClick={() => onNavigateTab('dora_compliance')}
                  className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer"
                >
                  <span>ISO 27001 / LPM / HDS Matrix</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: 5G SA SBA & NETWORK SLICING ISOLATION */}
      {activeSubTab === '5g_sba_slicing' && (
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-base font-bold text-slate-100">
                5G Standalone (SA) SBA, SEPP &amp; Network Slice Isolation Monitor
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Enforces mutual TLS 1.3 + OAuth2 NRF tokens across AMF/SMF/UDM/AUSF/UPF, SUCI subscriber identity concealment, and inter-PLMN SEPP N32-c/f roaming inspection.
              </p>
            </div>
            <button
              type="button"
              onClick={handleRotateAllSbaKeys}
              className="px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-mono text-xs font-bold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>Rotate NRF OAuth2 &amp; SEPP Keys</span>
            </button>
          </div>

          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 font-mono text-[10.5px] uppercase text-slate-400 bg-slate-950">
                  <th className="py-2.5 px-3">Slice ID &amp; S-NSSAI</th>
                  <th className="py-2.5 px-3">Slice Profile &amp; UPF Cluster</th>
                  <th className="py-2.5 px-3">SBA mTLS / SUCI</th>
                  <th className="py-2.5 px-3">SEPP N32 Roaming Policy</th>
                  <th className="py-2.5 px-3 text-right">Load</th>
                  <th className="py-2.5 px-3">Isolation</th>
                  <th className="py-2.5 px-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {slices.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-900/60 transition-colors">
                    <td className="py-3 px-3 font-mono whitespace-nowrap">
                      <div className="font-bold text-cyan-300">{s.id}</div>
                      <div className="text-[10.5px] text-slate-400">{s.sst}</div>
                    </td>
                    <td className="py-3 px-3">
                      <div className="font-semibold text-slate-100">{s.name}</div>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                        {s.upfCluster}
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono text-[11px] whitespace-nowrap">
                      <div
                        className={
                          s.mtlsOauth2Status === 'ENFORCED' ? 'text-emerald-400' : 'text-amber-300'
                        }
                      >
                        OAuth2/mTLS: {s.mtlsOauth2Status}
                      </div>
                      <div
                        className={
                          s.suciConcealment === 'ACTIVE' ? 'text-slate-300' : 'text-amber-300'
                        }
                      >
                        SUCI Concealment: {s.suciConcealment}
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono text-[11px] text-slate-300">
                      {s.seppPolicy}
                    </td>
                    <td className="py-3 px-3 font-mono text-right whitespace-nowrap tabular-nums">
                      <div className="text-slate-100 font-semibold">{s.throughputGbps} Gbps</div>
                      <div className="text-[10.5px] text-slate-400">
                        {s.activeSessionsK.toLocaleString()}k UEs
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono whitespace-nowrap">
                      {s.isolationState === 'ISOLATED' ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-bold">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>ISOLATED</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-rose-400 font-bold">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          <span>DRIFT ALERT</span>
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3 text-right font-mono whitespace-nowrap">
                      {s.isolationState === 'DRIFT_ALERT' || s.mtlsOauth2Status !== 'ENFORCED' ? (
                        <button
                          type="button"
                          onClick={() => handleEnforceSliceIsolation(s.id)}
                          className="px-2.5 py-1 rounded bg-amber-400 hover:bg-amber-300 text-slate-950 font-bold text-[11px] cursor-pointer"
                        >
                          Enforce Isolation
                        </button>
                      ) : (
                        <span className="text-[11px] text-slate-500">Zero-Trust Locked</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* TAB 3: MULTI-GEN SIGNALING FIREWALL (SS7 / DIAMETER / GTP / HTTP2 SBA) */}
      {activeSubTab === 'signaling_fw' && (
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-base font-bold text-slate-100">
                Multi-Generation Signaling Firewall (SS7 · Diameter · GTP-C/U · HTTP/2 SBA)
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Real-time detection and containment of subscriber geolocation stalking, roaming ULR spoofing, GTP-U tunnel exfiltration, and 5G SBI BOLA API abuse.
              </p>
            </div>
            <div className="inline-flex flex-wrap p-0.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px]">
              {(['ALL', 'SS7', 'DIAMETER', 'GTP-C', 'GTP-U', 'HTTP2-SBA'] as const).map((proto) => (
                <button
                  key={proto}
                  type="button"
                  onClick={() => setProtocolFilter(proto)}
                  className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    protocolFilter === proto
                      ? 'bg-slate-800 text-cyan-300 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {proto}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 font-mono text-[10.5px] uppercase text-slate-400 bg-slate-950">
                  <th className="py-2.5 px-3">Event &amp; Protocol</th>
                  <th className="py-2.5 px-3">Attack Vector &amp; Source PLMN</th>
                  <th className="py-2.5 px-3">Target NF</th>
                  <th className="py-2.5 px-3 text-right">Rate</th>
                  <th className="py-2.5 px-3">State</th>
                  <th className="py-2.5 px-3 text-right">Containment</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredSignaling.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-900/60 transition-colors">
                    <td className="py-3 px-3 font-mono whitespace-nowrap align-top">
                      <div className="font-bold text-slate-100">{ev.protocol}</div>
                      <div className="text-[10.5px] text-cyan-300">{ev.id}</div>
                      <div className="text-[10px] text-slate-500 tabular-nums">
                        {ev.timestampUtc.replace('T', ' ').slice(11, 19)} UTC
                      </div>
                    </td>
                    <td className="py-3 px-3 align-top max-w-md">
                      <div className="font-semibold text-slate-100">{ev.attackVector}</div>
                      <div className="text-[11px] font-mono text-amber-300/90 mt-0.5">
                        Source: {ev.sourcePlmn} · {ev.interfaceRef}
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono text-slate-300 whitespace-nowrap align-top">
                      {ev.targetNf}
                    </td>
                    <td className="py-3 px-3 font-mono text-right tabular-nums whitespace-nowrap align-top text-slate-200">
                      {ev.ratePps.toLocaleString()} pps
                    </td>
                    <td className="py-3 px-3 font-mono whitespace-nowrap align-top">
                      {ev.status === 'BLOCKED' ? (
                        <span className="text-emerald-400 font-bold">BLOCKED</span>
                      ) : ev.status === 'RATE_LIMITED' ? (
                        <span className="text-amber-300 font-bold">RATE LIMITED</span>
                      ) : (
                        <span className="text-rose-400 font-bold">DETECTED</span>
                      )}
                    </td>
                    <td className="py-3 px-3 text-right font-mono whitespace-nowrap align-top">
                      <div className="inline-flex items-center gap-1.5">
                        {ev.status !== 'RATE_LIMITED' && ev.status !== 'BLOCKED' && (
                          <button
                            type="button"
                            onClick={() => handleSignalingAction(ev.id, 'RATE_LIMITED')}
                            className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-amber-300 text-[11px] cursor-pointer"
                          >
                            Rate-Limit
                          </button>
                        )}
                        {ev.status !== 'BLOCKED' ? (
                          <button
                            type="button"
                            onClick={() => handleSignalingAction(ev.id, 'BLOCKED')}
                            className="px-2.5 py-1 rounded bg-rose-500 hover:bg-rose-400 text-slate-950 font-bold text-[11px] cursor-pointer"
                          >
                            Block Vector
                          </button>
                        ) : (
                          <span className="text-[11px] text-slate-500">Dropped at Edge</span>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* TAB 4: SALT TYPHOON DEFENSE — LAWFUL INTERCEPT & MANAGEMENT PLANE VAULT */}
      {activeSubTab === 'lawful_intercept' && (
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="pb-3 border-b border-slate-800">
            <h2 className="text-base font-bold text-slate-100">
              Salt Typhoon Defense — Lawful Intercept (LI) Mediation &amp; Management Plane Vault
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Hardens ETSI TS 102 232 / 3GPP X1-X2-X3 / FCC CALEA mediation nodes, isolates Privileged Access Workstations (PAWs), and blocks IT-to-Core Telecom (OSS/BSS) lateral pivots.
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {liAssets.map((asset) => {
              const isAlert =
                asset.adminPlaneIsolation === 'SHADOW_SESSION_ALERT' ||
                asset.warrantHashStatus === 'TAMPER_ALERT';
              return (
                <div
                  key={asset.id}
                  className={`p-4 rounded-lg border space-y-3 ${
                    isAlert
                      ? 'bg-rose-950/20 border-rose-700/70'
                      : 'bg-slate-950 border-slate-800'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="text-xs font-mono text-cyan-300">
                        {asset.id} · {asset.standard} · {asset.region}
                      </div>
                      <div className="text-sm font-bold text-slate-100 mt-0.5">
                        {asset.nodeName}
                      </div>
                    </div>
                    <span
                      className={`text-xs font-mono font-bold whitespace-nowrap ${
                        isAlert ? 'text-rose-400' : 'text-emerald-400'
                      }`}
                    >
                      {isAlert ? 'SHADOW SESSION ALERT' : 'AIRGAPPED OOB'}
                    </span>
                  </div>

                  <p className="text-xs text-slate-300 leading-relaxed">
                    {asset.telemetrySummary}
                  </p>

                  <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between gap-2 font-mono text-[11px]">
                    <span className="text-slate-400 tabular-nums">
                      Warrant Seal: <strong className="text-emerald-300">{asset.warrantHashStatus}</strong> · Audited {asset.lastAuditUtc.slice(11, 19)}Z
                    </span>
                    {isAlert ? (
                      <button
                        type="button"
                        onClick={() => handleLockLiPlane(asset.id)}
                        className="px-3 py-1.5 rounded bg-rose-500 hover:bg-rose-400 text-slate-950 font-bold cursor-pointer"
                      >
                        Quarantine &amp; Lock LI Plane
                      </button>
                    ) : (
                      <span className="text-emerald-400 font-semibold">Four-Eyes HSM Verified</span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* TAB 5: CAMARA / GSMA OPEN GATEWAY ANTI-FRAUD & TERABIT DDOS SCRUBBING */}
      {activeSubTab === 'camara_ddos' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* CAMARA Anti-Fraud APIs */}
          <div className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div>
                <h2 className="text-sm font-bold text-slate-100">
                  GSMA Open Gateway / CAMARA Anti-Fraud APIs
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Real-time SIM Swap Check, Number Verification &amp; Location APIs for banking/fintech partners.
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setSimSwapStrictMode((prev) => !prev);
                  setStatusNotice(
                    `CAMARA SIM-Swap strict 48h port-out velocity lock ${!simSwapStrictMode ? 'enabled' : 'set to advisory mode'}.`
                  );
                }}
                className={`px-3 py-1.5 rounded-lg font-mono text-xs font-bold whitespace-nowrap shrink-0 cursor-pointer ${
                  simSwapStrictMode
                    ? 'bg-emerald-500/20 border border-emerald-500/50 text-emerald-300'
                    : 'bg-slate-800 border border-slate-700 text-slate-300'
                }`}
              >
                Strict Port-Out Lock: {simSwapStrictMode ? 'ON' : 'OFF'}
              </button>
            </div>

            <div className="divide-y divide-slate-800 border border-slate-800 rounded-lg bg-slate-950">
              {INITIAL_CAMARA_APIS.map((api) => (
                <div key={api.id} className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <div className="text-xs font-bold text-slate-100">{api.apiName}</div>
                    <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                      {api.camaraSpec} · {api.consumerVertical}
                    </div>
                  </div>
                  <div className="font-mono text-right shrink-0 tabular-nums">
                    <div className="text-xs font-bold text-cyan-300">
                      {api.callsPerMin.toLocaleString()} req/min · {api.p99LatencyMs}ms
                    </div>
                    <div className="text-[11px] text-emerald-400">
                      {api.fraudBlocked24h.toLocaleString()} fraud attempts blocked (24h)
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Carrier Terabit DDoS Scrubbing Center */}
          <div className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div>
                <h2 className="text-sm font-bold text-slate-100">
                  Carrier DDoS Scrubbing Center (BGP Flowspec / RTBH / XDP)
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Inline terabit volumetric &amp; SIP/GTP signaling flood absorption across carrier peering edges.
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setFlowspecActive((prev) => !prev);
                  setStatusNotice(
                    `Automated BGP Flowspec (RFC 8955) + SmartNIC XDP scrubbing ${!flowspecActive ? 'engaged across all transit PoPs' : 'switched to manual trigger'}.`
                  );
                }}
                className={`px-3 py-1.5 rounded-lg font-mono text-xs font-bold whitespace-nowrap shrink-0 cursor-pointer ${
                  flowspecActive
                    ? 'bg-emerald-500 text-slate-950'
                    : 'bg-slate-800 border border-slate-700 text-amber-300'
                }`}
              >
                BGP Flowspec: {flowspecActive ? 'ENGAGED' : 'STANDBY'}
              </button>
            </div>

            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart
                  data={DDOS_SCRUBBING_SERIES}
                  margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
                >
                  <defs>
                    <linearGradient id="telcoCleanGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="telcoScrubGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.4} />
                      <stop offset="95%" stopColor="#f43f5e" stopOpacity={0.03} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="window" stroke="#64748b" tick={{ fontSize: 11 }} />
                  <YAxis stroke="#64748b" tick={{ fontSize: 11 }} unit="T" />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#020617',
                      borderColor: '#1e293b',
                      fontSize: '11px',
                      fontFamily: 'monospace',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="cleanTbps"
                    name="Clean Transit (Tbps)"
                    stroke="#22d3ee"
                    strokeWidth={2}
                    fill="url(#telcoCleanGrad)"
                  />
                  <Area
                    type="monotone"
                    dataKey="scrubbedTbps"
                    name="Scrubbed Attack (Tbps)"
                    stroke="#f43f5e"
                    strokeWidth={2}
                    fill="url(#telcoScrubGrad)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800 text-xs font-mono text-slate-400">
              <span>RPKI ROA Invalid Drop: Active (100% eBGP Peers)</span>
              <span className="text-emerald-400 tabular-nums">Peak Absorbed: 3.18 Tbps / 1.12M Kpps</span>
            </div>
          </div>
        </div>
      )}

      {/* TAB 6: OPEN RAN WG11, GSMA NESAS/SCAS, TM FORUM ODA & SUBSEA DAS */}
      {activeSubTab === 'oran_nesas_tmf' && (
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="pb-3 border-b border-slate-800">
            <h2 className="text-base font-bold text-slate-100">
              Open RAN (O-RAN WG11) · GSMA NESAS / SCAS · TM Forum Open APIs · Subsea DAS
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Continuous eBPF runtime integrity for Near-RT RIC xApps &amp; SMO rApps, GSMA NESAS supply-chain verification, TM Forum Gen5 autonomous API guardrails, and Distributed Acoustic Sensing (DAS) on subsea cables.
            </p>
          </div>

          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 font-mono text-[10.5px] uppercase text-slate-400 bg-slate-950">
                  <th className="py-2.5 px-3">Component &amp; Layer</th>
                  <th className="py-2.5 px-3">Assurance Standard</th>
                  <th className="py-2.5 px-3">Runtime Attestation &amp; Detail</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {oranComponents.map((comp) => (
                  <tr key={comp.id} className="hover:bg-slate-900/60 transition-colors">
                    <td className="py-3 px-3 align-top">
                      <div className="font-semibold text-slate-100">{comp.componentName}</div>
                      <div className="text-[11px] font-mono text-cyan-300 mt-0.5">
                        {comp.layer} · {comp.vendorOrSpec}
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono text-[11px] text-slate-300 align-top whitespace-nowrap">
                      <div>{comp.assuranceStandard}</div>
                      <div className="text-[10px] text-slate-500 mt-0.5">{comp.ebpfRuntimeHash}</div>
                    </td>
                    <td className="py-3 px-3 text-slate-300 align-top max-w-md">
                      {comp.detail}
                    </td>
                    <td className="py-3 px-3 font-mono whitespace-nowrap align-top">
                      {comp.complianceState === 'VERIFIED' ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-bold">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>VERIFIED</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-amber-300 font-bold">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          <span>REVIEW REQUIRED</span>
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3 text-right font-mono whitespace-nowrap align-top">
                      {comp.complianceState === 'REVIEW_REQUIRED' ? (
                        <button
                          type="button"
                          onClick={() => handleVerifyOranComponent(comp.id)}
                          className="px-2.5 py-1 rounded bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-[11px] cursor-pointer"
                        >
                          Attest &amp; Harden
                        </button>
                      ) : (
                        <span className="text-[11px] text-slate-500">NESAS Attested</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
};
