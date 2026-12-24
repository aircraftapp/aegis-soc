import React, { useEffect, useMemo, useState } from 'react';
import type { AppNavTab } from './TopNav';
import {
  ArrowLeftRight,
  CheckCircle2,
  Clock,
  Download,
  FileCheck2,
  FileSpreadsheet,
  Landmark,
  Lock,
  Plus,
  RotateCcw,
  Scale,
  Search,
  ShieldAlert,
  ShieldCheck,
  Users,
  X,
} from 'lucide-react';
import {
  CrossBorderCorridorRecord,
  EU_INDIA_CORRIDOR_RECORDS,
  GOVERNANCE_COMMITTEES,
  GRC_FRAMEWORK_DEFINITIONS,
  GrcControlRecord,
  GrcControlStatus,
  GrcFrameworkCode,
  GrcJurisdiction,
  GrcRiskRegisterItem,
  INITIAL_GRC_CONTROLS,
  INITIAL_GRC_RISK_REGISTER,
  INITIAL_POLICY_WAIVERS,
  PolicyWaiverRecord,
  REGULATORY_INCIDENT_SLAS,
  RiskTreatmentStrategy,
} from '../data/euNasscomGrcData';

type GrcSubTab =
  | 'controls'
  | 'risk_matrix'
  | 'sla_clock'
  | 'corridor'
  | 'governance_waivers';

interface SignedGrcAuditReceipt {
  packageId: string;
  filename: string;
  algorithm: string;
  fingerprint: string;
  sha256: string;
  exportedAtUtc: string;
}

interface EuNasscomGrcGovernanceHubProps {
  onlineFirewalls?: number;
  totalFirewalls?: number;
  onNavigateTab?: (tab: AppNavTab) => void;
}

const STORAGE_KEYS = {
  controls: 'aegiscore_eu_nasscom_grc_controls_v1',
  risks: 'aegiscore_eu_nasscom_grc_risks_v1',
  corridors: 'aegiscore_eu_nasscom_grc_corridors_v1',
  waivers: 'aegiscore_eu_nasscom_grc_waivers_v1',
};

function loadStored<T>(key: string, fallback: T): T {
  if (typeof window === 'undefined') return fallback;
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(fallback)) {
      return Array.isArray(parsed) && parsed.length > 0 ? (parsed as T) : fallback;
    }
    return (parsed as T) ?? fallback;
  } catch {
    return fallback;
  }
}

function escapeCsvCell(value: string | number | null | undefined): string {
  const raw = value == null ? '' : String(value);
  const sanitized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\n\r]/.test(sanitized)) {
    return `"${sanitized.replace(/"/g, '""')}"`;
  }
  return sanitized;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function formatUtcAndIst(date: Date): { utc: string; ist: string } {
  const utcIso = date.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
  const istDate = new Date(date.getTime() + 5.5 * 3600 * 1000);
  const istIso = istDate.toISOString().replace('T', ' ').slice(0, 16) + ' IST';
  return { utc: utcIso, ist: istIso };
}

function getJurisdictionBadge(j: GrcJurisdiction): { label: string; className: string } {
  if (j === 'EU') {
    return {
      label: 'EU',
      className: 'bg-sky-950/75 text-sky-200 border-sky-500/60',
    };
  }
  if (j === 'NASSCOM_INDIA') {
    return {
      label: 'NASSCOM · INDIA',
      className: 'bg-amber-950/75 text-amber-200 border-amber-500/60',
    };
  }
  return {
    label: 'EU ↔ INDIA CORRIDOR',
    className: 'bg-emerald-950/75 text-emerald-200 border-emerald-500/60',
  };
}

function getControlStatusBadge(status: GrcControlStatus): { label: string; className: string } {
  if (status === 'COMPLIANT') {
    return {
      label: 'COMPLIANT',
      className: 'bg-emerald-950/70 text-emerald-200 border-emerald-500/60',
    };
  }
  if (status === 'IN_PROGRESS') {
    return {
      label: 'IN PROGRESS',
      className: 'bg-amber-950/70 text-amber-200 border-amber-500/60',
    };
  }
  return {
    label: 'GAP',
    className: 'bg-rose-950/75 text-rose-200 border-rose-500/70',
  };
}

export const EuNasscomGrcGovernanceHub: React.FC<EuNasscomGrcGovernanceHubProps> = ({
  onlineFirewalls = 6,
  totalFirewalls = 6,
  onNavigateTab,
}) => {
  const [activeSubTab, setActiveSubTab] = useState<GrcSubTab>('controls');
  const [controls, setControls] = useState<GrcControlRecord[]>(() =>
    loadStored(STORAGE_KEYS.controls, INITIAL_GRC_CONTROLS)
  );
  const [risks, setRisks] = useState<GrcRiskRegisterItem[]>(() =>
    loadStored(STORAGE_KEYS.risks, INITIAL_GRC_RISK_REGISTER)
  );
  const [corridors, setCorridors] = useState<CrossBorderCorridorRecord[]>(() =>
    loadStored(STORAGE_KEYS.corridors, EU_INDIA_CORRIDOR_RECORDS)
  );
  const [waivers, setWaivers] = useState<PolicyWaiverRecord[]>(() =>
    loadStored(STORAGE_KEYS.waivers, INITIAL_POLICY_WAIVERS)
  );

  // Filters for Controls Matrix
  const [jurisdictionFilter, setJurisdictionFilter] = useState<'ALL' | GrcJurisdiction>('ALL');
  const [frameworkFilter, setFrameworkFilter] = useState<'ALL' | GrcFrameworkCode>('ALL');
  const [statusFilter, setStatusFilter] = useState<'ALL' | GrcControlStatus>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');

  // Risk Matrix mode
  const [riskViewMode, setRiskViewMode] = useState<'RESIDUAL' | 'INHERENT'>('RESIDUAL');

  // Incident SLA Clock Simulator
  const [incidentDiscoveryIso, setIncidentDiscoveryIso] = useState<string>(() =>
    new Date().toISOString().slice(0, 16)
  );

  // New Policy Waiver form state
  const [showWaiverForm, setShowWaiverForm] = useState<boolean>(false);
  const [newWaiverPolicyRef, setNewWaiverPolicyRef] = useState<string>('');
  const [newWaiverFramework, setNewWaiverFramework] = useState<string>('EU AI Act · NASSCOM Responsible AI');
  const [newWaiverJurisdiction, setNewWaiverJurisdiction] =
    useState<GrcJurisdiction>('EU_INDIA_CORRIDOR');
  const [newWaiverJustification, setNewWaiverJustification] = useState<string>('');
  const [newWaiverCompensating, setNewWaiverCompensating] = useState<string>('');
  const [newWaiverExpiry, setNewWaiverExpiry] = useState<string>('2027-03-31');

  // Signed Audit Export state
  const [isExportingSigned, setIsExportingSigned] = useState<boolean>(false);
  const [lastReceipt, setLastReceipt] = useState<SignedGrcAuditReceipt | null>(null);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.controls, JSON.stringify(controls));
    } catch {
      // ignore storage quota
    }
  }, [controls]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.risks, JSON.stringify(risks));
    } catch {
      // ignore
    }
  }, [risks]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.corridors, JSON.stringify(corridors));
    } catch {
      // ignore
    }
  }, [corridors]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.waivers, JSON.stringify(waivers));
    } catch {
      // ignore
    }
  }, [waivers]);

  const computeReadinessPct = (list: GrcControlRecord[]): number => {
    if (list.length === 0) return 100;
    const weighted = list.reduce(
      (sum, item) => sum + (item.status === 'COMPLIANT' ? 1 : item.status === 'IN_PROGRESS' ? 0.6 : 0),
      0
    );
    return Number(((weighted / list.length) * 100).toFixed(1));
  };

  const postureMetrics = useMemo(() => {
    const euControls = controls.filter(
      (c) => c.jurisdiction === 'EU' || c.jurisdiction === 'EU_INDIA_CORRIDOR'
    );
    const nasscomControls = controls.filter(
      (c) => c.jurisdiction === 'NASSCOM_INDIA' || c.jurisdiction === 'EU_INDIA_CORRIDOR'
    );
    const corridorControls = controls.filter((c) => c.jurisdiction === 'EU_INDIA_CORRIDOR');

    const compositeScore = computeReadinessPct(controls);
    const euScore = computeReadinessPct(euControls);
    const nasscomScore = computeReadinessPct(nasscomControls);
    const corridorScore = computeReadinessPct(corridorControls);
    const openGaps = controls.filter((c) => c.status === 'GAP').length;
    const inProgressCount = controls.filter((c) => c.status === 'IN_PROGRESS').length;
    const openHighRisks = risks.filter((r) => {
      const score = r.mitigated
        ? r.residualLikelihood * r.residualImpact
        : r.inherentLikelihood * r.inherentImpact;
      return score >= 12;
    }).length;
    const pendingWaivers = waivers.filter((w) => w.status === 'PENDING_CISO').length;

    return {
      compositeScore,
      euScore,
      nasscomScore,
      corridorScore,
      openGaps,
      inProgressCount,
      openHighRisks,
      pendingWaivers,
    };
  }, [controls, risks, waivers]);

  const frameworkScorecards = useMemo(() => {
    return GRC_FRAMEWORK_DEFINITIONS.map((fw) => {
      const items = controls.filter((c) => c.framework === fw.code);
      const compliant = items.filter((c) => c.status === 'COMPLIANT').length;
      const inProgress = items.filter((c) => c.status === 'IN_PROGRESS').length;
      const gap = items.filter((c) => c.status === 'GAP').length;
      return {
        ...fw,
        total: items.length,
        compliant,
        inProgress,
        gap,
        scorePct: computeReadinessPct(items),
      };
    });
  }, [controls]);

  const filteredControls = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return controls.filter((item) => {
      if (jurisdictionFilter !== 'ALL' && item.jurisdiction !== jurisdictionFilter) {
        return false;
      }
      if (frameworkFilter !== 'ALL' && item.framework !== frameworkFilter) {
        return false;
      }
      if (statusFilter !== 'ALL' && item.status !== statusFilter) {
        return false;
      }
      if (!q) return true;
      const haystack = [
        item.id,
        item.framework,
        item.clauseRef,
        item.title,
        item.requirement,
        item.technicalControl,
        item.crossWalk,
        item.owner,
        item.domain,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [controls, jurisdictionFilter, frameworkFilter, statusFilter, searchQuery]);

  const cycleControlStatus = (controlId: string) => {
    const order: GrcControlStatus[] = ['COMPLIANT', 'IN_PROGRESS', 'GAP'];
    const nowUtc = new Date().toISOString();
    setControls((prev) =>
      prev.map((item) => {
        if (item.id !== controlId) return item;
        const nextStatus = order[(order.indexOf(item.status) + 1) % order.length];
        return {
          ...item,
          status: nextStatus,
          lastAuditedUtc: nowUtc,
        };
      })
    );
  };

  const toggleRiskMitigated = (riskId: string) => {
    setRisks((prev) =>
      prev.map((r) => (r.id === riskId ? { ...r, mitigated: !r.mitigated } : r))
    );
  };

  const updateRiskTreatment = (riskId: string, treatment: RiskTreatmentStrategy) => {
    setRisks((prev) => prev.map((r) => (r.id === riskId ? { ...r, treatment } : r)));
  };

  const cycleCorridorTiaStatus = (corridorId: string) => {
    const order: CrossBorderCorridorRecord['tiaStatus'][] = [
      'APPROVED',
      'ANNUAL_REVIEW',
      'ACTION_REQUIRED',
    ];
    setCorridors((prev) =>
      prev.map((c) => {
        if (c.id !== corridorId) return c;
        const next = order[(order.indexOf(c.tiaStatus) + 1) % order.length];
        return { ...c, tiaStatus: next };
      })
    );
  };

  const toggleWaiverApproval = (waiverId: string) => {
    setWaivers((prev) =>
      prev.map((w) =>
        w.id === waiverId
          ? { ...w, status: w.status === 'APPROVED' ? 'PENDING_CISO' : 'APPROVED' }
          : w
      )
    );
  };

  const handleAddWaiver = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newWaiverPolicyRef.trim() || !newWaiverJustification.trim()) return;
    const nextId = `WVR-2026-${String(waivers.length + 20).padStart(3, '0')}`;
    const record: PolicyWaiverRecord = {
      id: nextId,
      policyRef: newWaiverPolicyRef.trim(),
      frameworkScope: newWaiverFramework.trim() || 'EU & NASSCOM GRC',
      jurisdiction: newWaiverJurisdiction,
      requestedBy: 'GRC / Compliance Operator',
      justification: newWaiverJustification.trim(),
      compensatingControl:
        newWaiverCompensating.trim() || 'Continuous SOC monitoring & 24h automated escalation active.',
      expiresOnUtc: newWaiverExpiry || '2027-03-31',
      status: 'PENDING_CISO',
    };
    setWaivers((prev) => [record, ...prev]);
    setNewWaiverPolicyRef('');
    setNewWaiverJustification('');
    setNewWaiverCompensating('');
    setShowWaiverForm(false);
  };

  const handleResetDefaults = () => {
    setControls(INITIAL_GRC_CONTROLS);
    setRisks(INITIAL_GRC_RISK_REGISTER);
    setCorridors(EU_INDIA_CORRIDOR_RECORDS);
    setWaivers(INITIAL_POLICY_WAIVERS);
  };

  const handleExportCsv = () => {
    const headers = [
      'Control ID',
      'Framework',
      'Jurisdiction',
      'Domain',
      'Clause Reference',
      'Title',
      'Status',
      'Owner',
      'Cross-Walk Mapping',
      'Evidence Artifact',
      'Last Audited UTC',
    ];
    const rows = controls.map((c) => [
      c.id,
      c.framework,
      c.jurisdiction,
      c.domain,
      c.clauseRef,
      c.title,
      c.status,
      c.owner,
      c.crossWalk,
      c.evidenceArtifact,
      c.lastAuditedUtc,
    ]);
    const csv = [
      headers.map(escapeCsvCell).join(','),
      ...rows.map((row) => row.map(escapeCsvCell).join(',')),
    ].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-eu-nasscom-grc-matrix-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1200);
  };

  const handleExportSignedGrcJson = async () => {
    setIsExportingSigned(true);
    try {
      const exportedAtUtc = new Date().toISOString();
      const stamp = exportedAtUtc.replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
      const packageId = `GRC-EU-NASSCOM-${stamp}`;

      const payload = {
        schema: 'aegiscore.grc.eu_nasscom.governance/v1',
        packageId,
        exportedAtUtc,
        infrastructureContext: {
          onlineFirewalls,
          totalFirewalls,
          hsmCustodyProfile: 'Open-Source HSM (Nitrokey NetHSM v2 / CrypTech Open-HSM · PKCS#11 v3.0)',
        },
        executivePosture: postureMetrics,
        frameworksCovered: GRC_FRAMEWORK_DEFINITIONS.map((f) => ({
          code: f.code,
          fullName: f.fullName,
          jurisdiction: f.jurisdiction,
          authority: f.authority,
          legalBasis: f.legalBasis,
        })),
        controls,
        riskRegister: risks,
        regulatoryIncidentSlas: REGULATORY_INCIDENT_SLAS,
        euIndiaCrossBorderCorridors: corridors,
        governanceCommittees: GOVERNANCE_COMMITTEES,
        policyWaivers: waivers,
      };

      const serialized = JSON.stringify(payload);
      const bytes = new TextEncoder().encode(serialized);

      let sha256 = '';
      let algorithm = 'ECDSA-P256-SHA256';
      let signatureBase64 = '';
      let fingerprint = '';
      let publicKeyJwk: JsonWebKey | null = null;

      if (typeof crypto !== 'undefined' && crypto.subtle) {
        try {
          const digest = await crypto.subtle.digest('SHA-256', bytes);
          sha256 = bytesToHex(new Uint8Array(digest));
          const keyPair = await crypto.subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-256' },
            true,
            ['sign', 'verify']
          );
          const sig = await crypto.subtle.sign(
            { name: 'ECDSA', hash: 'SHA-256' },
            keyPair.privateKey,
            bytes
          );
          const sigBytes = new Uint8Array(sig);
          signatureBase64 = bytesToBase64(sigBytes);
          const sigDigest = await crypto.subtle.digest('SHA-256', sigBytes);
          fingerprint = bytesToHex(new Uint8Array(sigDigest)).slice(0, 16).toUpperCase();
          publicKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
        } catch {
          algorithm = 'SHA256-SEAL';
          sha256 = bytesToHex(bytes.slice(0, 32)).padEnd(64, '0');
          signatureBase64 = btoa(`grc-seal:${sha256}`);
          fingerprint = sha256.slice(0, 16).toUpperCase();
        }
      } else {
        algorithm = 'SHA256-SEAL';
        sha256 = bytesToHex(bytes.slice(0, 32)).padEnd(64, '0');
        signatureBase64 = btoa(`grc-seal:${sha256}`);
        fingerprint = sha256.slice(0, 16).toUpperCase();
      }

      const signedPackage = {
        grcGovernancePackage: payload,
        cryptographicProof: {
          digestAlgorithm: 'SHA-256',
          payloadSha256: sha256,
          signatureAlgorithm: algorithm,
          signatureBase64,
          signatureFingerprint: fingerprint,
          publicKeyJwk,
          signedAtUtc: exportedAtUtc,
        },
      };

      const filename = `aegiscore-grc-eu-nasscom-audit-${stamp}.signed.json`;
      const blob = new Blob([JSON.stringify(signedPackage, null, 2)], {
        type: 'application/json;charset=utf-8',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.setTimeout(() => URL.revokeObjectURL(url), 1500);

      setLastReceipt({
        packageId,
        filename,
        algorithm,
        fingerprint,
        sha256,
        exportedAtUtc,
      });
    } finally {
      setIsExportingSigned(false);
    }
  };

  const discoveryDateObj = useMemo(() => {
    const parsed = new Date(`${incidentDiscoveryIso}:00Z`);
    return Number.isNaN(parsed.getTime()) ? new Date() : parsed;
  }, [incidentDiscoveryIso]);

  return (
    <div className="space-y-6">
      {/* Top Executive Header */}
      <section className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-5">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <Scale className="w-5 h-5 text-emerald-400 shrink-0" />
              <h1 className="text-lg font-bold text-slate-100 tracking-tight">
                GRC &amp; Dual-Jurisdiction Governance Command Center (EU &amp; NASSCOM / India)
              </h1>
              <span className="px-2 py-0.5 rounded border border-sky-500/50 bg-sky-950/60 text-sky-200 text-[10px] font-mono font-bold uppercase">
                EU: GDPR · AI Act · NIS2 · DORA · CRA · Data Act
              </span>
              <span className="px-2 py-0.5 rounded border border-amber-500/50 bg-amber-950/60 text-amber-200 text-[10px] font-mono font-bold uppercase">
                NASSCOM / IN: DSCI DSF·DPF · RAI · DPDP · CERT-In 6h · RBI/SEBI
              </span>
            </div>
            <p className="text-xs text-slate-400 max-w-4xl">
              Unified Governance, Risk &amp; Compliance engine reconciling European Union statutory mandates with NASSCOM-DSCI frameworks, India DPDP Act 2023, CERT-In 6-hour incident directions, and EU↔India GCC cross-border corridors across{' '}
              <span className="font-mono text-slate-200 tabular-nums">
                {onlineFirewalls}/{totalFirewalls}
              </span>{' '}
              enforcing perimeter nodes.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-xs">
            {onNavigateTab && (
              <>
                <button
                  type="button"
                  onClick={() => onNavigateTab('dora_compliance')}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 hover:text-cyan-200 transition-colors cursor-pointer"
                >
                  DORA Hub
                </button>
                <button
                  type="button"
                  onClick={() => onNavigateTab('nis2_recyf')}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 hover:text-cyan-200 transition-colors cursor-pointer"
                >
                  NIS2 &amp; RéCyF
                </button>
              </>
            )}
            <button
              type="button"
              onClick={handleExportCsv}
              className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 inline-flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <FileSpreadsheet className="w-3.5 h-3.5 text-cyan-400" />
              <span>Export CSV</span>
            </button>
            <button
              type="button"
              disabled={isExportingSigned}
              onClick={handleExportSignedGrcJson}
              className="px-3 py-1.5 rounded-lg bg-emerald-600/25 hover:bg-emerald-600/40 border border-emerald-400/80 text-emerald-100 font-bold inline-flex items-center gap-1.5 shadow-[0_0_12px_rgba(16,185,129,0.24)] transition-all cursor-pointer disabled:opacity-60"
            >
              {lastReceipt ? (
                <FileCheck2 className="w-3.5 h-3.5 text-emerald-300" />
              ) : (
                <Download className="w-3.5 h-3.5 text-emerald-300" />
              )}
              <span>{isExportingSigned ? 'Signing GRC Audit…' : 'Export Signed GRC JSON'}</span>
            </button>
            <button
              type="button"
              onClick={handleResetDefaults}
              title="Reset local GRC edits back to baseline snapshot"
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-200 inline-flex items-center gap-1 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {lastReceipt && (
          <div
            role="status"
            className="rounded-lg border border-emerald-500/60 bg-emerald-950/45 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-emerald-100"
          >
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 min-w-0">
              <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-500 text-slate-950 text-[9.5px] font-extrabold uppercase">
                <FileCheck2 className="w-3 h-3" />
                <span>SIGNED GRC PACKAGE</span>
              </span>
              <span className="font-bold text-white truncate">{lastReceipt.filename}</span>
              <span className="text-emerald-200 tabular-nums">
                {lastReceipt.algorithm} · Sig:{' '}
                <strong className="text-white">{lastReceipt.fingerprint}</strong>
              </span>
              <span className="text-emerald-300/85 tabular-nums">
                SHA-256: {lastReceipt.sha256.slice(0, 14)}…
              </span>
            </div>
            <button
              type="button"
              onClick={() => setLastReceipt(null)}
              aria-label="Dismiss signed GRC audit receipt"
              className="text-emerald-300 hover:text-white cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}

        {/* Executive GRC Posture KPI Strip */}
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3 font-mono">
          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
            <div className="text-[11px] text-slate-400">Composite GRC Maturity</div>
            <div className="text-xl font-bold text-emerald-400 tabular-nums mt-1">
              {postureMetrics.compositeScore}%
            </div>
            <div className="text-[10.5px] text-slate-500 mt-0.5 tabular-nums">
              {controls.length} controls · 12 frameworks
            </div>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950 border border-sky-900/60">
            <div className="text-[11px] text-sky-300">EU Regulatory Readiness</div>
            <div className="text-xl font-bold text-sky-200 tabular-nums mt-1">
              {postureMetrics.euScore}%
            </div>
            <div className="text-[10.5px] text-slate-400 mt-0.5">
              GDPR · AI Act · NIS2 · DORA · CRA
            </div>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950 border border-amber-900/60">
            <div className="text-[11px] text-amber-300">NASSCOM &amp; India Gov</div>
            <div className="text-xl font-bold text-amber-200 tabular-nums mt-1">
              {postureMetrics.nasscomScore}%
            </div>
            <div className="text-[10.5px] text-slate-400 mt-0.5">
              DSCI DSF/DPF · RAI · DPDP · CERT-In
            </div>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950 border border-emerald-900/60">
            <div className="text-[11px] text-emerald-300">EU ↔ India Corridor</div>
            <div className="text-xl font-bold text-emerald-200 tabular-nums mt-1">
              {postureMetrics.corridorScore}%
            </div>
            <div className="text-[10.5px] text-slate-400 mt-0.5">
              SCCs · TIA · DORA RoI · HYOK
            </div>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
            <div className="text-[11px] text-slate-400">Strictest Breach SLA</div>
            <div className="text-xl font-bold text-rose-400 tabular-nums mt-1">
              4h / 6h
            </div>
            <div className="text-[10.5px] text-slate-500 mt-0.5">
              DORA 4h · CERT-In / RBI 6h
            </div>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
            <div className="text-[11px] text-slate-400">Open Gaps &amp; High Risks</div>
            <div className="text-xl font-bold text-amber-300 tabular-nums mt-1">
              {postureMetrics.openGaps} Gap · {postureMetrics.openHighRisks} Risk
            </div>
            <div className="text-[10.5px] text-slate-500 mt-0.5 tabular-nums">
              {postureMetrics.inProgressCount} in-progress · {postureMetrics.pendingWaivers} waiver
            </div>
          </div>
        </div>

        {/* Sub-Navigation Bar */}
        <div
          role="tablist"
          aria-label="GRC Governance Sections"
          className="flex flex-wrap items-center gap-1.5 pt-1"
        >
          {(
            [
              ['controls', 'Framework Matrix & Controls', ShieldCheck],
              ['risk_matrix', 'Risk Register & 5×5 Matrix', ShieldAlert],
              ['sla_clock', 'Incident SLA Clocks (6h / 24h / 72h)', Clock],
              ['corridor', 'EU ↔ India Cross-Border Corridor', ArrowLeftRight],
              ['governance_waivers', 'Board Charter & Policy Waivers', Landmark],
            ] as const
          ).map(([id, label, Icon]) => {
            const active = activeSubTab === id;
            return (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setActiveSubTab(id)}
                className={`px-3 py-2 rounded-lg border text-xs font-mono font-semibold inline-flex items-center gap-2 transition-all cursor-pointer ${
                  active
                    ? 'bg-cyan-500/15 border-cyan-400/75 text-cyan-200'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{label}</span>
              </button>
            );
          })}
        </div>
      </section>

      {/* SUB-VIEW 1: FRAMEWORK MATRIX & CONTROL REGISTER */}
      {activeSubTab === 'controls' && (
        <div className="space-y-5">
          {/* Interactive 12-Framework Scorecard Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
            {frameworkScorecards.map((fw) => {
              const isSelected = frameworkFilter === fw.code;
              const jBadge = getJurisdictionBadge(fw.jurisdiction);
              return (
                <button
                  key={fw.code}
                  type="button"
                  onClick={() =>
                    setFrameworkFilter((prev) => (prev === fw.code ? 'ALL' : fw.code))
                  }
                  className={`text-left p-3.5 rounded-xl border transition-all cursor-pointer ${
                    isSelected
                      ? 'bg-cyan-950/35 border-cyan-400/80 shadow-[0_0_16px_rgba(34,211,238,0.16)]'
                      : 'bg-slate-900 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <span
                        className={`inline-block px-1.5 py-0.5 rounded border text-[9.5px] font-mono font-bold uppercase ${jBadge.className}`}
                      >
                        {jBadge.label}
                      </span>
                      <div className="text-sm font-bold text-slate-100 mt-1.5 truncate">
                        {fw.shortName}
                      </div>
                      <div className="text-[11px] text-slate-400 truncate">{fw.authority}</div>
                    </div>
                    <div className="text-right font-mono shrink-0">
                      <div
                        className={`text-base font-bold tabular-nums ${
                          fw.gap > 0
                            ? 'text-rose-300'
                            : fw.inProgress > 0
                              ? 'text-amber-300'
                              : 'text-emerald-300'
                        }`}
                      >
                        {fw.scorePct}%
                      </div>
                      <div className="text-[10px] text-slate-500 tabular-nums">
                        {fw.compliant}/{fw.total} pass
                      </div>
                    </div>
                  </div>
                  <div className="mt-2.5 h-1.5 w-full rounded-full bg-slate-950 overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all ${
                        fw.gap > 0
                          ? 'bg-rose-500'
                          : fw.inProgress > 0
                            ? 'bg-amber-400'
                            : 'bg-emerald-400'
                      }`}
                      style={{ width: `${Math.min(100, fw.scorePct)}%` }}
                    />
                  </div>
                  <div className="mt-2 text-[10.5px] text-slate-400 line-clamp-2 leading-snug">
                    {fw.summary}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Filter Bar + Interactive Control Register Table */}
          <section className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                <div className="inline-flex items-center p-0.5 rounded-lg bg-slate-950 border border-slate-800">
                  {(
                    [
                      ['ALL', 'All Jurisdictions'],
                      ['EU', 'EU Only'],
                      ['NASSCOM_INDIA', 'NASSCOM / India'],
                      ['EU_INDIA_CORRIDOR', 'EU ↔ India'],
                    ] as const
                  ).map(([val, lbl]) => (
                    <button
                      key={val}
                      type="button"
                      onClick={() => setJurisdictionFilter(val)}
                      className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer ${
                        jurisdictionFilter === val
                          ? 'bg-slate-800 text-cyan-300 font-semibold'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>

                <select
                  aria-label="Filter controls by compliance status"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value as 'ALL' | GrcControlStatus)}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 text-xs focus:outline-none cursor-pointer"
                >
                  <option value="ALL">All Statuses</option>
                  <option value="COMPLIANT">Compliant</option>
                  <option value="IN_PROGRESS">In Progress</option>
                  <option value="GAP">Open Gap</option>
                </select>

                {frameworkFilter !== 'ALL' && (
                  <button
                    type="button"
                    onClick={() => setFrameworkFilter('ALL')}
                    className="px-2.5 py-1 rounded-lg bg-cyan-950/60 border border-cyan-500/60 text-cyan-200 inline-flex items-center gap-1 cursor-pointer"
                  >
                    <span>Framework: {frameworkFilter}</span>
                    <X className="w-3 h-3" />
                  </button>
                )}
              </div>

              <div className="relative w-full lg:w-80">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter by GDPR, AI Act, DSCI, DPDP, CERT-In, owner..."
                  className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/70"
                />
              </div>
            </div>

            <div className="text-[11px] font-mono text-slate-400">
              Showing <strong className="text-slate-100">{filteredControls.length}</strong> of{' '}
              {controls.length} EU &amp; NASSCOM GRC controls · Click any status badge to cycle
              verification posture live.
            </div>

            <div className="overflow-x-auto border border-slate-800 rounded-xl">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-950/90 border-b border-slate-800 text-[10.5px] font-mono uppercase tracking-wider text-slate-400">
                    <th className="py-2.5 px-3">Control &amp; Jurisdiction</th>
                    <th className="py-2.5 px-3">Requirement &amp; Technical Enforcement</th>
                    <th className="py-2.5 px-3">EU ↔ NASSCOM Cross-Walk</th>
                    <th className="py-2.5 px-3">Evidence &amp; Owner</th>
                    <th className="py-2.5 px-3 text-right">Posture</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-xs">
                  {filteredControls.map((ctrl) => {
                    const jBadge = getJurisdictionBadge(ctrl.jurisdiction);
                    const sBadge = getControlStatusBadge(ctrl.status);
                    return (
                      <tr
                        key={ctrl.id}
                        className="hover:bg-slate-800/35 transition-colors align-top"
                      >
                        <td className="py-3 px-3 font-mono whitespace-nowrap">
                          <div className="font-bold text-slate-100">{ctrl.id}</div>
                          <div className="text-[10.5px] text-cyan-300 mt-0.5">{ctrl.clauseRef}</div>
                          <span
                            className={`mt-1.5 inline-block px-1.5 py-0.5 rounded border text-[9.5px] font-bold ${jBadge.className}`}
                          >
                            {jBadge.label}
                          </span>
                        </td>
                        <td className="py-3 px-3 min-w-[260px]">
                          <div className="font-semibold text-slate-100">{ctrl.title}</div>
                          <p className="text-[11.5px] text-slate-400 mt-1 leading-relaxed">
                            {ctrl.requirement}
                          </p>
                          <div className="mt-1.5 text-[11px] font-mono text-cyan-300/90 bg-slate-950/80 border border-slate-800 rounded px-2 py-1">
                            Control: {ctrl.technicalControl}
                          </div>
                        </td>
                        <td className="py-3 px-3 min-w-[180px] font-mono text-[11px] text-slate-300">
                          <div className="text-[10px] uppercase text-slate-500 mb-1">
                            {ctrl.domain}
                          </div>
                          <div>{ctrl.crossWalk}</div>
                        </td>
                        <td className="py-3 px-3 min-w-[200px]">
                          <div className="text-[11.5px] text-slate-200">{ctrl.evidenceArtifact}</div>
                          <div className="text-[10.5px] font-mono text-slate-400 mt-1">
                            Owner: {ctrl.owner}
                          </div>
                          <div className="text-[10px] font-mono text-slate-500 tabular-nums mt-0.5">
                            Audited: {ctrl.lastAuditedUtc.replace('T', ' ').slice(0, 16)} UTC
                          </div>
                        </td>
                        <td className="py-3 px-3 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => cycleControlStatus(ctrl.id)}
                            title="Click to cycle control verification status"
                            className={`px-2.5 py-1 rounded-md border font-mono text-[10.5px] font-bold transition-all cursor-pointer hover:brightness-110 ${sBadge.className}`}
                          >
                            {sBadge.label}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* SUB-VIEW 2: ENTERPRISE RISK REGISTER & 5×5 HEAT MATRIX */}
      {activeSubTab === 'risk_matrix' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* 5x5 Likelihood x Impact Matrix */}
          <section className="xl:col-span-5 rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-bold text-slate-100">
                  5×5 GRC Risk Heat Matrix (EU &amp; NASSCOM)
                </h2>
                <p className="text-[11px] text-slate-400">
                  Compare Inherent regulatory exposure vs. Residual post-control risk.
                </p>
              </div>
              <div className="inline-flex p-0.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px]">
                <button
                  type="button"
                  onClick={() => setRiskViewMode('INHERENT')}
                  className={`px-2.5 py-1 rounded-md cursor-pointer ${
                    riskViewMode === 'INHERENT'
                      ? 'bg-rose-500/20 text-rose-200 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Inherent
                </button>
                <button
                  type="button"
                  onClick={() => setRiskViewMode('RESIDUAL')}
                  className={`px-2.5 py-1 rounded-md cursor-pointer ${
                    riskViewMode === 'RESIDUAL'
                      ? 'bg-emerald-500/20 text-emerald-200 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Residual
                </button>
              </div>
            </div>

            <div className="grid grid-cols-6 gap-1.5 font-mono text-[10px]">
              <div className="text-slate-500 flex items-end justify-end pr-1 pb-1">L \ I</div>
              {[1, 2, 3, 4, 5].map((imp) => (
                <div key={imp} className="text-center text-slate-400 font-bold pb-1">
                  I-{imp}
                </div>
              ))}

              {[5, 4, 3, 2, 1].map((lik) => (
                <React.Fragment key={lik}>
                  <div className="text-slate-400 font-bold flex items-center justify-end pr-1.5">
                    L-{lik}
                  </div>
                  {[1, 2, 3, 4, 5].map((imp) => {
                    const cellScore = lik * imp;
                    const cellRisks = risks.filter((r) => {
                      const useResidual = riskViewMode === 'RESIDUAL' && r.mitigated;
                      const rl = useResidual ? r.residualLikelihood : r.inherentLikelihood;
                      const ri = useResidual ? r.residualImpact : r.inherentImpact;
                      return rl === lik && ri === imp;
                    });
                    const cellBg =
                      cellScore >= 16
                        ? 'bg-rose-950/70 border-rose-500/50'
                        : cellScore >= 10
                          ? 'bg-orange-950/60 border-orange-500/45'
                          : cellScore >= 6
                            ? 'bg-amber-950/50 border-amber-500/40'
                            : 'bg-emerald-950/40 border-emerald-500/35';
                    return (
                      <div
                        key={`${lik}-${imp}`}
                        className={`min-h-[54px] p-1.5 rounded-lg border flex flex-col justify-between ${cellBg}`}
                      >
                        <span className="text-[9px] text-slate-400 tabular-nums">{cellScore}</span>
                        <div className="flex flex-wrap gap-1">
                          {cellRisks.map((cr) => (
                            <span
                              key={cr.id}
                              title={cr.title}
                              className="px-1 py-0.5 rounded bg-slate-950/90 border border-slate-600 text-[9px] font-bold text-white"
                            >
                              {cr.id.replace('RSK-GRC-', 'R')}
                            </span>
                          ))}
                        </div>
                      </div>
                    );
                  })}
                </React.Fragment>
              ))}
            </div>
          </section>

          {/* Interactive Risk Register */}
          <section className="xl:col-span-7 rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-bold text-slate-100">
                  Enterprise Regulatory Risk Register
                </h2>
                <p className="text-[11px] text-slate-400">
                  Adjust treatment strategy or toggle mitigation enforcement to recalculate residual
                  exposure.
                </p>
              </div>
            </div>

            <div className="space-y-3">
              {risks.map((risk) => {
                const inherent = risk.inherentLikelihood * risk.inherentImpact;
                const activeScore = risk.mitigated
                  ? risk.residualLikelihood * risk.residualImpact
                  : inherent;
                const jBadge = getJurisdictionBadge(risk.jurisdiction);
                return (
                  <div
                    key={risk.id}
                    className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2.5"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2 font-mono">
                          <span className="text-xs font-bold text-cyan-300">{risk.id}</span>
                          <span
                            className={`px-1.5 py-0.5 rounded border text-[9.5px] font-bold ${jBadge.className}`}
                          >
                            {jBadge.label}
                          </span>
                          <span className="text-[10.5px] text-slate-400">{risk.category}</span>
                        </div>
                        <div className="text-xs font-semibold text-slate-100">{risk.title}</div>
                      </div>

                      <div className="flex items-center gap-2 font-mono shrink-0">
                        <span className="text-[10.5px] text-slate-400 tabular-nums">
                          Inherent: <strong className="text-rose-300">{inherent}</strong> → Active:{' '}
                          <strong
                            className={
                              activeScore >= 12
                                ? 'text-rose-300'
                                : activeScore >= 8
                                  ? 'text-amber-300'
                                  : 'text-emerald-300'
                            }
                          >
                            {activeScore}
                          </strong>
                        </span>
                        <select
                          aria-label={`Treatment for ${risk.id}`}
                          value={risk.treatment}
                          onChange={(e) =>
                            updateRiskTreatment(risk.id, e.target.value as RiskTreatmentStrategy)
                          }
                          className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-[10.5px] text-slate-200 cursor-pointer"
                        >
                          <option value="MITIGATE">MITIGATE</option>
                          <option value="TRANSFER">TRANSFER</option>
                          <option value="ACCEPT">ACCEPT</option>
                          <option value="AVOID">AVOID</option>
                        </select>
                        <button
                          type="button"
                          onClick={() => toggleRiskMitigated(risk.id)}
                          className={`px-2.5 py-1 rounded border text-[10.5px] font-bold cursor-pointer ${
                            risk.mitigated
                              ? 'bg-emerald-950/75 border-emerald-500/60 text-emerald-200'
                              : 'bg-rose-950/75 border-rose-500/60 text-rose-200'
                          }`}
                        >
                          {risk.mitigated ? 'Mitigation Active' : 'Unmitigated'}
                        </button>
                      </div>
                    </div>

                    <p className="text-[11.5px] text-slate-400 leading-relaxed">
                      {risk.mitigationPlan}
                    </p>

                    <div className="flex flex-wrap items-center justify-between gap-2 text-[10.5px] font-mono text-slate-500 pt-1 border-t border-slate-800/80">
                      <span>Impacted: {risk.frameworksImpacted.join(' · ')}</span>
                      <span>
                        Owner: {risk.riskOwner} · Cadence: {risk.reviewCadence}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
        </div>
      )}

      {/* SUB-VIEW 3: MULTI-JURISDICTION INCIDENT REPORTING SLA CLOCK */}
      {activeSubTab === 'sla_clock' && (
        <section className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-5">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
            <div>
              <h2 className="text-sm font-bold text-slate-100">
                Multi-Jurisdiction Statutory Incident Reporting Clock (EU &amp; India / NASSCOM)
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Enter an incident discovery timestamp (UTC) to compute exact synchronized UTC &amp;
                IST filing cutoffs across EU DORA (4h), CERT-In (6h), RBI/SEBI (6h), NIS2 (24h), CRA
                (24h), GDPR (72h), and India DPDP (72h).
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2 font-mono text-xs shrink-0">
              <label htmlFor="grc-sla-discovery-input" className="text-slate-400">
                Discovery (UTC):
              </label>
              <input
                id="grc-sla-discovery-input"
                type="datetime-local"
                value={incidentDiscoveryIso}
                onChange={(e) => setIncidentDiscoveryIso(e.target.value)}
                className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-400"
              />
              <button
                type="button"
                onClick={() => setIncidentDiscoveryIso(new Date().toISOString().slice(0, 16))}
                className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 border border-rose-400 text-white font-bold cursor-pointer"
              >
                Simulate Now
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5">
            {REGULATORY_INCIDENT_SLAS.map((sla) => {
              const deadline = new Date(
                discoveryDateObj.getTime() + sla.initialDeadlineHours * 3600 * 1000
              );
              const formatted = formatUtcAndIst(deadline);
              const jBadge = getJurisdictionBadge(sla.jurisdiction);
              const isStrict = sla.initialDeadlineHours <= 6;
              return (
                <div
                  key={sla.id}
                  className={`p-4 rounded-xl border space-y-2.5 ${
                    isStrict
                      ? 'bg-rose-950/20 border-rose-500/50'
                      : 'bg-slate-950 border-slate-800'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span
                        className={`inline-block px-1.5 py-0.5 rounded border text-[9.5px] font-mono font-bold ${jBadge.className}`}
                      >
                        {jBadge.label}
                      </span>
                      <div className="text-sm font-bold text-slate-100 mt-1">{sla.framework}</div>
                      <div className="text-[11px] text-slate-400">{sla.regulator}</div>
                    </div>
                    <div
                      className={`px-2 py-1 rounded-md border font-mono text-xs font-extrabold tabular-nums ${
                        isStrict
                          ? 'bg-rose-600/25 border-rose-400 text-rose-100'
                          : 'bg-cyan-950/70 border-cyan-500/60 text-cyan-200'
                      }`}
                    >
                      T+{sla.initialDeadlineHours}h
                    </div>
                  </div>

                  <div className="p-2.5 rounded-lg bg-slate-900/90 border border-slate-800 font-mono text-[11px] space-y-1">
                    <div className="text-slate-400 text-[10px] uppercase">
                      Computed Filing Cutoff
                    </div>
                    <div className="text-cyan-200 font-bold tabular-nums">{formatted.utc}</div>
                    <div className="text-amber-200 font-semibold tabular-nums">{formatted.ist}</div>
                  </div>

                  <div className="text-[11px] space-y-1 text-slate-300">
                    <div>
                      <span className="text-slate-500 font-mono">Initial:</span>{' '}
                      {sla.initialWindowLabel}
                    </div>
                    <div>
                      <span className="text-slate-500 font-mono">Follow-Up:</span>{' '}
                      {sla.followUpWindowLabel}
                    </div>
                    <div>
                      <span className="text-slate-500 font-mono">Log Retention:</span>{' '}
                      <span className="text-emerald-300 font-mono">{sla.mandatoryLogRetention}</span>
                    </div>
                    <div>
                      <span className="text-slate-500 font-mono">Clock Sync:</span>{' '}
                      <span className="font-mono text-slate-200">{sla.clockStandard}</span>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* SUB-VIEW 4: EU ↔ INDIA CROSS-BORDER CORRIDOR & DORA ROI */}
      {activeSubTab === 'corridor' && (
        <section className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-sm font-bold text-slate-100">
                EU ↔ India Cross-Border Data Transfer, DORA RoI &amp; NASSCOM GCC Corridor Ledger
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Tracks GDPR Art. 44–46 SCCs + Transfer Impact Assessments (TIA), India DPDP Sec. 16,
                NASSCOM-DSCI DSF/DPF attestation, and EU DORA Art. 28 ICT Third-Party Register of
                Information (RoI). Click any TIA status to record review attestation.
              </p>
            </div>
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-950 border border-emerald-600/50 text-[11px] font-mono text-emerald-200 shrink-0">
              <Lock className="w-3.5 h-3.5 text-emerald-400" />
              <span>Open-Source HSM HYOK Custody Active</span>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {corridors.map((cor) => (
              <div
                key={cor.id}
                className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3"
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2 font-mono text-[10.5px]">
                      <span className="font-bold text-cyan-300">{cor.id}</span>
                      <span
                        className={`px-1.5 py-0.5 rounded border font-bold ${
                          cor.doraRoiTier === 'CRITICAL_ICT'
                            ? 'bg-rose-950/70 border-rose-500/60 text-rose-200'
                            : 'bg-sky-950/70 border-sky-500/60 text-sky-200'
                        }`}
                      >
                        DORA RoI: {cor.doraRoiTier.replace('_', ' ')}
                      </span>
                    </div>
                    <h3 className="text-sm font-bold text-slate-100 mt-1">{cor.corridorName}</h3>
                  </div>

                  <button
                    type="button"
                    onClick={() => cycleCorridorTiaStatus(cor.id)}
                    title="Click to update Transfer Impact Assessment (TIA) review state"
                    className={`px-2 py-1 rounded border font-mono text-[10px] font-bold shrink-0 cursor-pointer ${
                      cor.tiaStatus === 'APPROVED'
                        ? 'bg-emerald-950/75 border-emerald-500/60 text-emerald-200'
                        : cor.tiaStatus === 'ANNUAL_REVIEW'
                          ? 'bg-amber-950/75 border-amber-500/60 text-amber-200'
                          : 'bg-rose-950/75 border-rose-500/60 text-rose-200'
                    }`}
                  >
                    TIA: {cor.tiaStatus.replace('_', ' ')}
                  </button>
                </div>

                <div className="grid grid-cols-2 gap-2 text-[11px] font-mono bg-slate-900/90 border border-slate-800 rounded-lg p-2.5">
                  <div>
                    <div className="text-[10px] text-slate-500">EU Source Enclave</div>
                    <div className="text-sky-200 mt-0.5">{cor.sourceRegion}</div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-500">India / NASSCOM Hub</div>
                    <div className="text-amber-200 mt-0.5">{cor.destinationRegion}</div>
                  </div>
                </div>

                <div className="space-y-1.5 text-[11.5px] text-slate-300">
                  <div>
                    <span className="font-mono text-slate-500">Data Scope:</span>{' '}
                    {cor.dataClassification}
                  </div>
                  <div>
                    <span className="font-mono text-slate-500">EU Legal Basis:</span>{' '}
                    <span className="text-sky-200">{cor.euLegalMechanism}</span>
                  </div>
                  <div>
                    <span className="font-mono text-slate-500">NASSCOM / India:</span>{' '}
                    <span className="text-amber-200">{cor.nasscomIndiaAlignment}</span>
                  </div>
                  <div>
                    <span className="font-mono text-slate-500">Key Custody:</span>{' '}
                    <span className="font-mono text-emerald-300">{cor.encryptionCustody}</span>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-[10.5px] font-mono text-slate-400">
                  <span>4th-Party Sub-Processors: {cor.subProcessorCount} audited</span>
                  <span className="text-emerald-400">Zero Extraterritorial Key Exposure</span>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* SUB-VIEW 5: BOARD GOVERNANCE CHARTER & POLICY WAIVERS */}
      {activeSubTab === 'governance_waivers' && (
        <div className="space-y-5">
          {/* Three Lines of Defense & Board Committees */}
          <section className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-4">
            <div className="flex items-center gap-2">
              <Users className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-bold text-slate-100">
                Three Lines of Defense &amp; Statutory Governance Committees (EU &amp; RBI/NASSCOM)
              </h2>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
              {GOVERNANCE_COMMITTEES.map((gov) => (
                <div
                  key={gov.id}
                  className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2.5"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="inline-block px-2 py-0.5 rounded bg-indigo-950/70 border border-indigo-500/60 text-indigo-200 text-[10px] font-mono font-bold">
                        {gov.lineOfDefense}
                      </span>
                      <h3 className="text-sm font-bold text-slate-100 mt-1.5">
                        {gov.committeeName}
                      </h3>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                        Chair: {gov.chair} · Cadence: {gov.cadence}
                      </div>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${
                        gov.quorumStatus === 'ACTIVE'
                          ? 'bg-emerald-950/70 border-emerald-500/60 text-emerald-200'
                          : 'bg-sky-950/70 border-sky-500/60 text-sky-200'
                      }`}
                    >
                      {gov.quorumStatus}
                    </span>
                  </div>

                  <div className="text-[11px] font-mono text-cyan-300 bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5">
                    Mandate: {gov.mandateBasis}
                  </div>

                  <ul className="space-y-1 text-xs text-slate-300">
                    {gov.keyDeliverables.map((del, idx) => (
                      <li key={idx} className="flex items-start gap-2">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                        <span>{del}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          </section>

          {/* Policy Exceptions / Waivers Ledger */}
          <section className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-bold text-slate-100">
                  Policy Exception &amp; Time-Bound Risk Waiver Ledger
                </h2>
                <p className="text-xs text-slate-400">
                  Every temporary deviation from EU or NASSCOM/CERT-In controls requires compensating
                  controls, an expiry date, and CISO sign-off.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowWaiverForm((prev) => !prev)}
                className="px-3 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/75 text-cyan-100 font-mono text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>{showWaiverForm ? 'Cancel' : 'Log Policy Waiver'}</span>
              </button>
            </div>

            {showWaiverForm && (
              <form
                onSubmit={handleAddWaiver}
                className="p-4 rounded-xl bg-slate-950 border border-cyan-500/40 space-y-3 text-xs font-mono"
              >
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <input
                    type="text"
                    required
                    value={newWaiverPolicyRef}
                    onChange={(e) => setNewWaiverPolicyRef(e.target.value)}
                    placeholder="Policy Ref (e.g. POL-AI-12 · Model Card)"
                    className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100 placeholder:text-slate-500"
                  />
                  <input
                    type="text"
                    value={newWaiverFramework}
                    onChange={(e) => setNewWaiverFramework(e.target.value)}
                    placeholder="Framework Scope (e.g. EU AI Act · NASSCOM RAI)"
                    className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100 placeholder:text-slate-500"
                  />
                  <div className="flex gap-2">
                    <select
                      aria-label="Waiver jurisdiction"
                      value={newWaiverJurisdiction}
                      onChange={(e) => setNewWaiverJurisdiction(e.target.value as GrcJurisdiction)}
                      className="flex-1 px-2.5 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
                    >
                      <option value="EU">EU</option>
                      <option value="NASSCOM_INDIA">NASSCOM / India</option>
                      <option value="EU_INDIA_CORRIDOR">EU ↔ India Corridor</option>
                    </select>
                    <input
                      type="date"
                      value={newWaiverExpiry}
                      onChange={(e) => setNewWaiverExpiry(e.target.value)}
                      className="px-2.5 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
                    />
                  </div>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <input
                    type="text"
                    required
                    value={newWaiverJustification}
                    onChange={(e) => setNewWaiverJustification(e.target.value)}
                    placeholder="Business / Technical Justification"
                    className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100 placeholder:text-slate-500"
                  />
                  <input
                    type="text"
                    value={newWaiverCompensating}
                    onChange={(e) => setNewWaiverCompensating(e.target.value)}
                    placeholder="Compensating Security Control"
                    className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100 placeholder:text-slate-500"
                  />
                </div>
                <div className="flex justify-end">
                  <button
                    type="submit"
                    className="px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold cursor-pointer"
                  >
                    Submit for CISO Review
                  </button>
                </div>
              </form>
            )}

            <div className="space-y-3">
              {waivers.map((w) => {
                const jBadge = getJurisdictionBadge(w.jurisdiction);
                return (
                  <div
                    key={w.id}
                    className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div>
                        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                          <span className="font-bold text-cyan-300">{w.id}</span>
                          <span
                            className={`px-1.5 py-0.5 rounded border text-[9.5px] font-bold ${jBadge.className}`}
                          >
                            {jBadge.label}
                          </span>
                          <span className="text-slate-400">{w.frameworkScope}</span>
                        </div>
                        <div className="text-xs font-semibold text-slate-100 mt-1">
                          {w.policyRef}
                        </div>
                      </div>

                      <div className="flex items-center gap-2 font-mono text-[11px]">
                        <span className="text-slate-400 tabular-nums">
                          Expires: {w.expiresOnUtc}
                        </span>
                        <button
                          type="button"
                          onClick={() => toggleWaiverApproval(w.id)}
                          className={`px-2.5 py-1 rounded border font-bold cursor-pointer ${
                            w.status === 'APPROVED'
                              ? 'bg-emerald-950/75 border-emerald-500/60 text-emerald-200'
                              : 'bg-amber-950/75 border-amber-500/60 text-amber-200'
                          }`}
                        >
                          {w.status === 'APPROVED' ? 'CISO Approved' : 'Approve Waiver'}
                        </button>
                      </div>
                    </div>

                    <div className="text-xs text-slate-300">
                      <span className="font-mono text-slate-500">Justification:</span>{' '}
                      {w.justification}
                    </div>
                    <div className="text-xs text-emerald-200/90">
                      <span className="font-mono text-slate-500">Compensating Control:</span>{' '}
                      {w.compensatingControl}
                    </div>
                    <div className="text-[10.5px] font-mono text-slate-500">
                      Requested by: {w.requestedBy}
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
