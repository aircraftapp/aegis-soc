import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ArrowRightLeft,
  Check,
  CheckCircle2,
  Download,
  KeyRound,
  Network,
  RefreshCw,
  Settings2,
  ShieldAlert,
  X,
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { useI18n } from '../i18n/translations';
import { AppNavTab } from './TopNav';

export type PamConnectorId = 'cyberark' | 'wallix' | 'illumio';
export type ConnectorStatus = 'CONNECTED' | 'SYNCING' | 'DRIFT_DETECTED' | 'PAUSED';
export type AuthBindingMode = 'VAULT_OIDC_JWT' | 'MTLS_HSM_CERT' | 'SCOPED_PRINCIPAL_TOKEN';
export type SyncCadence = '15s' | '60s' | '300s';
export type EnforcementPosture = 'FULL_ENFORCE' | 'SELECTIVE_AUDIT' | 'VISIBILITY_ONLY';

export interface PamMicrosegConnector {
  id: PamConnectorId;
  name: string;
  vendor: string;
  category: 'PAM_VAULT_SECRETS' | 'SOVEREIGN_PAM_BASTION' | 'HOST_MICROSEG_PCE';
  endpointHost: string;
  scopePath: string;
  vaultBindingRef: string;
  authMode: AuthBindingMode;
  syncCadence: SyncCadence;
  enforcement: EnforcementPosture;
  status: ConnectorStatus;
  latencyMs: number;
  lastSyncUtc: string;
  revision: number;
  autoRemediateEnabled: boolean;
  bastionRingfenceBound: boolean;
  complianceTags: string[];
  metrics: {
    primaryLabel: string;
    primaryLabelFr: string;
    primaryValue: number;
    secondaryLabel: string;
    secondaryLabelFr: string;
    secondaryValue: number;
    tertiaryLabel: string;
    tertiaryLabelFr: string;
    tertiaryValue: string;
  };
}

interface ConnectorEventLog {
  id: string;
  timestampUtc: string;
  connectorId: PamConnectorId | 'bridge';
  connectorName: string;
  action: string;
  outcome: 'SUCCESS' | 'WARN' | 'ENFORCED';
  latencyMs: number;
  detail: string;
}

interface PamMicrosegConnectorsPanelProps {
  onNavigateTab?: (tab: AppNavTab) => void;
  onSelectApiPlatform?: (platform: PamConnectorId) => void;
}

const INITIAL_CONNECTORS: PamMicrosegConnector[] = [
  {
    id: 'cyberark',
    name: 'CyberArk Privilege Cloud & Conjur',
    vendor: 'CyberArk',
    category: 'PAM_VAULT_SECRETS',
    endpointHost: 'https://vault.aegiscore.eu/PasswordVault/API',
    scopePath: 'Safe: AegisCore-Tier0-FW · Conjur: eu-sovereign-banking',
    vaultBindingRef: 'oidc://workload-sa/cyberark-pvwa-conjur-prod',
    authMode: 'VAULT_OIDC_JWT',
    syncCadence: '15s',
    enforcement: 'FULL_ENFORCE',
    status: 'CONNECTED',
    latencyMs: 38,
    lastSyncUtc: 'Just synced',
    revision: 14,
    autoRemediateEnabled: true,
    bastionRingfenceBound: true,
    complianceTags: ['NIST 800-53', 'DORA', 'PCI-DSS 4.0', 'ISO 27001'],
    metrics: {
      primaryLabel: 'Vaulted Accounts',
      primaryLabelFr: 'Comptes Coffrés',
      primaryValue: 1284,
      secondaryLabel: 'Active Conjur JWTs',
      secondaryLabelFr: 'JWT Conjur Actifs',
      secondaryValue: 342,
      tertiaryLabel: 'Rotation SLA',
      tertiaryLabelFr: 'SLA Rotation',
      tertiaryValue: '190 ms',
    },
  },
  {
    id: 'wallix',
    name: 'WALLIX Bastion v3 & WALLIX One',
    vendor: 'WALLIX (EU Sovereign)',
    category: 'SOVEREIGN_PAM_BASTION',
    endpointHost: 'https://bastion.aegiscore.eu/api/v3.12',
    scopePath: 'Targets: Purdue-L2-OT-ICS · SecNumCloud-Edge-FW',
    vaultBindingRef: 'mtls://hsm-slot-02/wallix-bastion-soar-client',
    authMode: 'MTLS_HSM_CERT',
    syncCadence: '15s',
    enforcement: 'FULL_ENFORCE',
    status: 'CONNECTED',
    latencyMs: 29,
    lastSyncUtc: 'Just synced',
    revision: 11,
    autoRemediateEnabled: true,
    bastionRingfenceBound: true,
    complianceTags: ['ANSSI CSPN', 'BSI BSZ', 'NIS2', 'ISA 62443'],
    metrics: {
      primaryLabel: 'Live Monitored Sessions',
      primaryLabelFr: 'Sessions Supervisées',
      primaryValue: 47,
      secondaryLabel: 'OCR Rules Armed',
      secondaryLabelFr: 'Règles OCR Actives',
      secondaryValue: 186,
      tertiaryLabel: '4-Eyes Break-Glass',
      tertiaryLabelFr: 'Double Contrôle',
      tertiaryValue: 'ENFORCED',
    },
  },
  {
    id: 'illumio',
    name: 'Illumio Core PCE v2 & VEN Fleet',
    vendor: 'Illumio',
    category: 'HOST_MICROSEG_PCE',
    endpointHost: 'https://pce.aegiscore.eu:8443/api/v2/orgs/1',
    scopePath: 'Labels: Role · App · Env · Loc (Bare-Metal, Linux, Windows, Unix)',
    vaultBindingRef: 'mtls://hsm-slot-04/illumio-pce-org1-policy-sync',
    authMode: 'SCOPED_PRINCIPAL_TOKEN',
    syncCadence: '60s',
    enforcement: 'FULL_ENFORCE',
    status: 'DRIFT_DETECTED',
    latencyMs: 44,
    lastSyncUtc: '6m ago (2 VEN labels pending)',
    revision: 28,
    autoRemediateEnabled: true,
    bastionRingfenceBound: true,
    complianceTags: ['NIST SP 800-207', 'DORA', 'SWIFT CSP', 'NIS2'],
    metrics: {
      primaryLabel: 'Managed OS VENs',
      primaryLabelFr: 'VEN OS Gérés',
      primaryValue: 412,
      secondaryLabel: 'Active Label Policies',
      secondaryLabelFr: 'Politiques Labels',
      secondaryValue: 96,
      tertiaryLabel: 'Quarantine Ringfence',
      tertiaryLabelFr: 'Quarantaine Active',
      tertiaryValue: '2 Hosts',
    },
  },
];

const INITIAL_AUDIT_LOGS: ConnectorEventLog[] = [
  {
    id: 'log-1',
    timestampUtc: '06:42:11Z',
    connectorId: 'bridge',
    connectorName: 'PAM ↔ Illumio Bridge',
    action: 'JIT_RINGFENCE_SYNC',
    outcome: 'ENFORCED',
    latencyMs: 112,
    detail:
      'Bound WALLIX Bastion egress (10.10.4.20/32) + CyberArk PSM (10.10.4.21/32) as sole allowed SSH/RDP sources in Illumio PCE policy rev 28.',
  },
  {
    id: 'log-2',
    timestampUtc: '06:40:04Z',
    connectorId: 'cyberark',
    connectorName: 'CyberArk Privilege Cloud & Conjur',
    action: 'EPHEMERAL_JWT_ROTATION',
    outcome: 'SUCCESS',
    latencyMs: 38,
    detail:
      'Verified OIDC workload identity binding; rotated 14 NSX Manager & Avi Controller service credentials with zero plaintext exposure.',
  },
  {
    id: 'log-3',
    timestampUtc: '06:38:52Z',
    connectorId: 'wallix',
    connectorName: 'WALLIX Bastion v3 & WALLIX One',
    action: 'OCR_SESSION_STREAM_OK',
    outcome: 'SUCCESS',
    latencyMs: 29,
    detail:
      'HSM mTLS handshake verified; 47 active SSH/RDP/OT sessions streaming real-time OCR metadata to AegisCore SOAR.',
  },
  {
    id: 'log-4',
    timestampUtc: '06:36:19Z',
    connectorId: 'illumio',
    connectorName: 'Illumio Core PCE v2 & VEN Fleet',
    action: 'DRIFT_CHECK_DETECTED',
    outcome: 'WARN',
    latencyMs: 44,
    detail:
      '2 newly provisioned bare-metal Linux VENs awaiting Role:App:Env:Loc label provisioning and Bastion-only admin ringfence sync.',
  },
];

const PAM_MICROSEG_BRIDGE_RULES = [
  {
    id: 'BR-01',
    sourcePam: 'CyberArk PSM / Conjur',
    targetMicroseg: 'Illumio Core PCE (VEN nftables / WFP)',
    trigger: 'JIT Elevation Approved (15–60m TTL)',
    triggerFr: 'Élévation JIT Approuvée (TTL 15–60 min)',
    enforcement: 'Provision ephemeral TCP/22 & TCP/3389 flow strictly from PSM VIP → Target VEN Label; auto-strip on checkout close',
    enforcementFr: 'Provisionne un flux éphémère TCP/22 & TCP/3389 depuis le VIP PSM → Label VEN cible ; révocation auto en fin de session',
    sla: '< 140 ms',
  },
  {
    id: 'BR-02',
    sourcePam: 'WALLIX Bastion v3 OCR',
    targetMicroseg: 'Illumio Core PCE + OpenBSD PF / NSX DFW',
    trigger: 'OCR Forbidden Command (Modbus FC06 / sudo / dump)',
    triggerFr: 'Commande Interdite OCR (Modbus FC06 / sudo / dump)',
    enforcement: 'DELETE /api/sessions/current + swap Illumio workload label to role-quarantine (Full Enforcement) in parallel',
    enforcementFr: 'DELETE /api/sessions/current + bascule du label Illumio vers role-quarantine (Enforcement Total) en parallèle',
    sla: '< 210 ms',
  },
  {
    id: 'BR-03',
    sourcePam: 'Illumio PCE Flow Anomaly',
    targetMicroseg: 'CyberArk Privilege Cloud + WALLIX One',
    trigger: 'Blocked East-West Lateral Scan from Admin Subnet',
    triggerFr: 'Scan Latéral Est-Ouest Bloqué depuis Sous-Réseau Admin',
    enforcement: 'Force CyberArk account group password rotation, revoke Conjur workload JWT, and lock WALLIX JIT authorization',
    enforcementFr: 'Force la rotation du groupe CyberArk, révoque le JWT Conjur et verrouille l’autorisation JIT WALLIX',
    sla: '< 260 ms',
  },
];

export const PamMicrosegConnectorsPanel: React.FC<PamMicrosegConnectorsPanelProps> = ({
  onNavigateTab,
  onSelectApiPlatform,
}) => {
  const { isSocLight } = useTheme();
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [connectors, setConnectors] = useState<PamMicrosegConnector[]>(INITIAL_CONNECTORS);
  const [auditLogs, setAuditLogs] = useState<ConnectorEventLog[]>(INITIAL_AUDIT_LOGS);
  const [editingId, setEditingId] = useState<PamConnectorId | null>(null);
  const [draftEndpoint, setDraftEndpoint] = useState('');
  const [draftScope, setDraftScope] = useState('');
  const [draftBinding, setDraftBinding] = useState('');
  const [draftAuthMode, setDraftAuthMode] = useState<AuthBindingMode>('VAULT_OIDC_JWT');
  const [draftCadence, setDraftCadence] = useState<SyncCadence>('15s');
  const [draftEnforcement, setDraftEnforcement] = useState<EnforcementPosture>('FULL_ENFORCE');
  const [isSyncingAll, setIsSyncingAll] = useState(false);
  const [bridgeSyncing, setBridgeSyncing] = useState(false);
  const [statusFeedback, setStatusFeedback] = useState<string | null>(null);
  const timersRef = useRef<number[]>([]);

  useEffect(() => {
    return () => {
      timersRef.current.forEach((id) => window.clearTimeout(id));
    };
  }, []);

  const appendLog = (entry: Omit<ConnectorEventLog, 'id' | 'timestampUtc'>) => {
    const nowUtc = new Date().toISOString().slice(11, 19) + 'Z';
    setAuditLogs((prev) => [
      {
        ...entry,
        id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        timestampUtc: nowUtc,
      },
      ...prev.slice(0, 14),
    ]);
  };

  const triggerConnectorAction = (
    id: PamConnectorId,
    actionCode: string,
    detail: string,
    outcome: 'SUCCESS' | 'ENFORCED' = 'SUCCESS'
  ) => {
    setConnectors((prev) =>
      prev.map((c) => (c.id === id ? { ...c, status: 'SYNCING' } : c))
    );
    const target = connectors.find((c) => c.id === id);
    const timer = window.setTimeout(() => {
      const nowUtc = new Date().toISOString().slice(11, 19) + 'Z';
      const measuredLatency = Math.max(18, (target?.latencyMs ?? 35) + Math.floor(Math.random() * 9 - 4));
      setConnectors((prev) =>
        prev.map((c) =>
          c.id === id
            ? {
                ...c,
                status: 'CONNECTED',
                lastSyncUtc: nowUtc,
                latencyMs: measuredLatency,
                revision: c.revision + 1,
                bastionRingfenceBound: actionCode === 'PUSH_BASTION_RINGFENCE' ? true : c.bastionRingfenceBound,
              }
            : c
        )
      );
      appendLog({
        connectorId: id,
        connectorName: target?.name ?? id,
        action: actionCode,
        outcome,
        latencyMs: measuredLatency,
        detail,
      });
      setStatusFeedback(`${target?.name ?? id}: ${detail}`);
    }, 520);
    timersRef.current.push(timer);
  };

  const handleSyncAllConnectors = () => {
    setIsSyncingAll(true);
    setConnectors((prev) => prev.map((c) => ({ ...c, status: 'SYNCING' })));

    const timer = window.setTimeout(() => {
      const nowUtc = new Date().toISOString().slice(11, 19) + 'Z';
      setConnectors((prev) =>
        prev.map((c) => ({
          ...c,
          status: 'CONNECTED',
          lastSyncUtc: nowUtc,
          revision: c.revision + 1,
        }))
      );
      appendLog({
        connectorId: 'bridge',
        connectorName: 'CyberArk + WALLIX + Illumio Fabric',
        action: 'UNIFIED_CONNECTOR_SYNC',
        outcome: 'ENFORCED',
        latencyMs: 96,
        detail:
          'Synchronized CyberArk Vault/Conjur tokens, WALLIX Bastion v3 OCR policies, and Illumio Core PCE v2 VEN labels with zero drift.',
      });
      setStatusFeedback(
        isFr
          ? 'Connecteurs CyberArk, WALLIX Bastion et Illumio Core PCE synchronisés sans dérive.'
          : 'All 3 PAM & microsegmentation connectors (CyberArk, WALLIX, Illumio) synchronized with zero drift.'
      );
      setIsSyncingAll(false);
    }, 680);
    timersRef.current.push(timer);
  };

  const handlePushPamMicrosegBridge = () => {
    setBridgeSyncing(true);
    const timer = window.setTimeout(() => {
      const nowUtc = new Date().toISOString().slice(11, 19) + 'Z';
      setConnectors((prev) =>
        prev.map((c) => ({
          ...c,
          status: 'CONNECTED',
          bastionRingfenceBound: true,
          lastSyncUtc: nowUtc,
          revision: c.revision + 1,
        }))
      );
      appendLog({
        connectorId: 'bridge',
        connectorName: 'PAM ↔ Illumio Ringfence Bridge',
        action: 'BASTION_ONLY_ADMIN_RINGFENCE',
        outcome: 'ENFORCED',
        latencyMs: 128,
        detail:
          'Pushed Bastion-only administrative ringfence: Illumio VENs now allow TCP/22, 3389, 5986 strictly from CyberArk PSM & WALLIX Bastion IPs.',
      });
      setStatusFeedback(
        isFr
          ? 'Verrouillage administratif Bastion-Only poussé vers les 412 VEN Illumio.'
          : 'Bastion-only administrative ringfence pushed across all 412 Illumio VEN workloads.'
      );
      setBridgeSyncing(false);
    }, 640);
    timersRef.current.push(timer);
  };

  const openConfigEditor = (conn: PamMicrosegConnector) => {
    setEditingId(conn.id);
    setDraftEndpoint(conn.endpointHost);
    setDraftScope(conn.scopePath);
    setDraftBinding(conn.vaultBindingRef);
    setDraftAuthMode(conn.authMode);
    setDraftCadence(conn.syncCadence);
    setDraftEnforcement(conn.enforcement);
  };

  const handleSaveConfig = (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingId) return;
    const cleanHost = draftEndpoint.trim();
    const cleanScope = draftScope.trim();
    const cleanBinding = draftBinding.trim();
    if (!cleanHost || !cleanScope || !cleanBinding) return;

    const target = connectors.find((c) => c.id === editingId);
    const nowUtc = new Date().toISOString().slice(11, 19) + 'Z';
    setConnectors((prev) =>
      prev.map((c) =>
        c.id === editingId
          ? {
              ...c,
              endpointHost: cleanHost,
              scopePath: cleanScope,
              vaultBindingRef: cleanBinding,
              authMode: draftAuthMode,
              syncCadence: draftCadence,
              enforcement: draftEnforcement,
              status: 'CONNECTED',
              lastSyncUtc: nowUtc,
              revision: c.revision + 1,
            }
          : c
      )
    );
    appendLog({
      connectorId: editingId,
      connectorName: target?.name ?? editingId,
      action: 'CONNECTOR_CONFIG_UPDATED',
      outcome: 'SUCCESS',
      latencyMs: target?.latencyMs ?? 32,
      detail: `Updated endpoint (${cleanHost}), auth binding (${draftAuthMode}), cadence (${draftCadence}), and posture (${draftEnforcement}).`,
    });
    setStatusFeedback(`Saved connector configuration for ${target?.name ?? editingId}.`);
    setEditingId(null);
  };

  const handleToggleAutoRemediate = (id: PamConnectorId) => {
    const target = connectors.find((c) => c.id === id);
    const nextState = !target?.autoRemediateEnabled;
    setConnectors((prev) =>
      prev.map((c) => (c.id === id ? { ...c, autoRemediateEnabled: nextState } : c))
    );
    appendLog({
      connectorId: id,
      connectorName: target?.name ?? id,
      action: nextState ? 'AUTO_REMEDIATE_ARMED' : 'AUTO_REMEDIATE_MANUAL',
      outcome: nextState ? 'ENFORCED' : 'WARN',
      latencyMs: 14,
      detail: nextState
        ? 'Closed-loop SOAR automated revocation & quarantine hook armed.'
        : 'Switched connector to human-in-the-loop approval mode.',
    });
  };

  const handleExportConnectorsJson = () => {
    const nowIso = new Date().toISOString();
    const payload = {
      schema: 'AEGISCORE-PAM-MICROSEG-CONNECTORS-V1',
      exportedUtc: nowIso,
      secretPolicy: 'ZERO_PLAINTEXT_VAULT_MTLS_REFERENCES_ONLY',
      connectors: connectors.map((c) => ({
        id: c.id,
        name: c.name,
        endpointHost: c.endpointHost,
        scopePath: c.scopePath,
        vaultBindingRef: c.vaultBindingRef,
        authMode: c.authMode,
        syncCadence: c.syncCadence,
        enforcement: c.enforcement,
        status: c.status,
        revision: c.revision,
        autoRemediateEnabled: c.autoRemediateEnabled,
        bastionRingfenceBound: c.bastionRingfenceBound,
      })),
      pamToMicrosegBridgeRules: PAM_MICROSEG_BRIDGE_RULES,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-pam-illumio-connectors-${nowIso.slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const connectedCount = useMemo(
    () => connectors.filter((c) => c.status === 'CONNECTED').length,
    [connectors]
  );
  const driftCount = useMemo(
    () => connectors.filter((c) => c.status === 'DRIFT_DETECTED').length,
    [connectors]
  );

  return (
    <div className="space-y-6" data-testid="pam-microseg-connectors-panel">
      {/* Top Connector Health & Global Sync Bar */}
      <div
        className={`rounded-xl border p-5 space-y-4 ${
          isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/80 border-slate-800'
        }`}
      >
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800/70">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
              <span className="text-amber-400 font-bold">
                {isFr
                  ? 'CONNECTEURS PAM & MICRO-SEGMENTATION EN DIRECT'
                  : 'LIVE PAM & MICROSEGMENTATION CONNECTORS'}
              </span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="text-slate-400">
                CyberArk Privilege Cloud / Conjur · WALLIX Bastion v3 · Illumio Core PCE v2
              </span>
            </div>
            <h3 className="text-base font-bold">
              {isFr
                ? 'Connecteurs Zero-Secret (mTLS / OIDC Vault) & Pont JIT Bastion ↔ VEN Illumio'
                : 'Zero-Secret Vaulted Connectors (mTLS / OIDC) & Real-Time PAM ↔ Illumio VEN Enforcement Bridge'}
            </h3>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleSyncAllConnectors}
              disabled={isSyncingAll}
              className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isSyncingAll ? 'animate-spin' : ''}`} />
              <span>
                {isSyncingAll
                  ? isFr
                    ? 'Synchronisation…'
                    : 'Syncing Connectors…'
                  : isFr
                    ? 'Synchroniser les 3 Connecteurs'
                    : 'Sync All 3 Connectors'}
              </span>
            </button>
            <button
              type="button"
              onClick={handlePushPamMicrosegBridge}
              disabled={bridgeSyncing}
              className={`px-3.5 py-2 rounded-lg border text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors ${
                isSocLight
                  ? 'bg-emerald-50 hover:bg-emerald-100 border-emerald-400 text-emerald-900'
                  : 'bg-emerald-950/50 hover:bg-emerald-900/50 border-emerald-700/80 text-emerald-300'
              }`}
            >
              <ArrowRightLeft className={`w-3.5 h-3.5 ${bridgeSyncing ? 'animate-spin' : ''}`} />
              <span>
                {isFr ? 'Pousser Ringfence Bastion → Illumio' : 'Push Bastion → Illumio Ringfence'}
              </span>
            </button>
            <button
              type="button"
              onClick={handleExportConnectorsJson}
              className={`px-3 py-2 rounded-lg border text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors ${
                isSocLight
                  ? 'bg-slate-50 hover:bg-slate-100 border-slate-300 text-slate-800'
                  : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
              }`}
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              <span>{isFr ? 'Exporter JSON' : 'Export JSON'}</span>
            </button>
          </div>
        </div>

        {/* 4-Metric Summary Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
          <div
            className={`rounded-lg border p-3 ${
              isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/80 border-slate-800'
            }`}
          >
            <div className="text-[11px] text-slate-400">
              {isFr ? 'État Connecteurs' : 'Connector Health'}
            </div>
            <div className="text-sm font-bold text-emerald-400 tabular-nums mt-0.5">
              {connectedCount} / {connectors.length} CONNECTED
            </div>
            <div className="text-[10.5px] text-slate-500">
              {driftCount > 0
                ? `${driftCount} connector awaiting policy reconcile`
                : 'Zero policy drift across PAM & PCE'}
            </div>
          </div>

          <div
            className={`rounded-lg border p-3 ${
              isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/80 border-slate-800'
            }`}
          >
            <div className="text-[11px] text-slate-400">
              {isFr ? 'Secrets & Sessions PAM' : 'Vaulted Accounts & Sessions'}
            </div>
            <div className="text-sm font-bold text-sky-400 tabular-nums mt-0.5">
              1,284 Vaulted · 47 Live
            </div>
            <div className="text-[10.5px] text-slate-500">CyberArk PVWA/Conjur + WALLIX v3</div>
          </div>

          <div
            className={`rounded-lg border p-3 ${
              isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/80 border-slate-800'
            }`}
          >
            <div className="text-[11px] text-slate-400">
              {isFr ? 'VEN Illumio Ringfencés' : 'Illumio VEN Ringfence'}
            </div>
            <div className="text-sm font-bold text-amber-400 tabular-nums mt-0.5">
              412 OS Workloads
            </div>
            <div className="text-[10.5px] text-slate-500">SSH/RDP locked to Bastion VIPs</div>
          </div>

          <div
            className={`rounded-lg border p-3 ${
              isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/80 border-slate-800'
            }`}
          >
            <div className="text-[11px] text-slate-400">
              {isFr ? 'Authentification Connecteurs' : 'Credential Posture'}
            </div>
            <div className="text-sm font-bold text-purple-400 mt-0.5">Zero Plaintext Keys</div>
            <div className="text-[10.5px] text-slate-500">HSM mTLS &amp; OIDC Workload JWT</div>
          </div>
        </div>

        {statusFeedback && (
          <div className="rounded-lg border border-emerald-700/70 bg-emerald-950/35 px-3.5 py-2 text-xs font-mono text-emerald-300 flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
              <span>{statusFeedback}</span>
            </span>
            <button
              type="button"
              onClick={() => setStatusFeedback(null)}
              className="text-emerald-400/80 hover:text-emerald-200 cursor-pointer"
              aria-label="Dismiss notification"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}
      </div>

      {/* 3 Dedicated Live Connector Cards: CyberArk, WALLIX, Illumio */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        {connectors.map((conn) => {
          const isEditing = editingId === conn.id;
          const accentBorder =
            conn.id === 'cyberark'
              ? 'border-sky-700/70'
              : conn.id === 'wallix'
                ? 'border-emerald-700/70'
                : 'border-amber-700/70';
          const accentText =
            conn.id === 'cyberark'
              ? 'text-sky-400'
              : conn.id === 'wallix'
                ? 'text-emerald-400'
                : 'text-amber-400';

          return (
            <div
              key={conn.id}
              data-testid={`connector-card-${conn.id}`}
              className={`rounded-xl border p-5 flex flex-col justify-between gap-4 transition-colors ${
                isSocLight
                  ? `bg-white ${accentBorder}`
                  : `bg-slate-900/85 ${accentBorder}`
              }`}
            >
              <div className="space-y-4">
                {/* Card Header */}
                <div className="flex items-start justify-between gap-3 pb-3 border-b border-slate-800/70">
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center gap-2 text-[11px] font-mono">
                      <span className={`font-bold ${accentText}`}>{conn.vendor}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="text-slate-400 tabular-nums">rev {conn.revision}</span>
                    </div>
                    <h4 className="text-sm font-bold leading-snug">{conn.name}</h4>
                  </div>

                  <div className="flex flex-col items-end gap-1 shrink-0 font-mono text-[10.5px]">
                    <span
                      className={`px-2 py-0.5 rounded font-bold inline-flex items-center gap-1 ${
                        conn.status === 'CONNECTED'
                          ? 'bg-emerald-950/70 text-emerald-300 border border-emerald-700/70'
                          : conn.status === 'SYNCING'
                            ? 'bg-cyan-950/70 text-cyan-300 border border-cyan-700/70'
                            : 'bg-amber-950/70 text-amber-300 border border-amber-700/70'
                      }`}
                    >
                      {conn.status === 'SYNCING' ? (
                        <RefreshCw className="w-3 h-3 animate-spin" />
                      ) : conn.status === 'CONNECTED' ? (
                        <Check className="w-3 h-3" />
                      ) : (
                        <ShieldAlert className="w-3 h-3" />
                      )}
                      <span>{conn.status}</span>
                    </span>
                    <span className="text-slate-400 tabular-nums">
                      {conn.latencyMs} ms · {conn.syncCadence}
                    </span>
                  </div>
                </div>

                {/* Endpoint & Zero-Secret Binding Metadata */}
                <div
                  className={`rounded-lg border p-3 space-y-1.5 font-mono text-[11px] ${
                    isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/80 border-slate-800'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-500">ENDPOINT</span>
                    <span className="text-cyan-400 truncate max-w-[220px]" title={conn.endpointHost}>
                      {conn.endpointHost}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-500">AUTH BIND</span>
                    <span className="text-purple-300 truncate max-w-[220px]" title={conn.vaultBindingRef}>
                      {conn.vaultBindingRef}
                    </span>
                  </div>
                  <div className="text-[10.5px] text-slate-400 pt-1 border-t border-slate-800/60 truncate" title={conn.scopePath}>
                    {conn.scopePath}
                  </div>
                </div>

                {/* Connector KPIs */}
                <div className="grid grid-cols-3 gap-2 font-mono text-center">
                  <div
                    className={`rounded-lg border p-2 ${
                      isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/60 border-slate-800'
                    }`}
                  >
                    <div className={`text-sm font-bold tabular-nums ${accentText}`}>
                      {conn.metrics.primaryValue.toLocaleString()}
                    </div>
                    <div className="text-[10px] text-slate-400 leading-tight mt-0.5">
                      {isFr ? conn.metrics.primaryLabelFr : conn.metrics.primaryLabel}
                    </div>
                  </div>
                  <div
                    className={`rounded-lg border p-2 ${
                      isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/60 border-slate-800'
                    }`}
                  >
                    <div className="text-sm font-bold tabular-nums text-slate-100">
                      {conn.metrics.secondaryValue.toLocaleString()}
                    </div>
                    <div className="text-[10px] text-slate-400 leading-tight mt-0.5">
                      {isFr ? conn.metrics.secondaryLabelFr : conn.metrics.secondaryLabel}
                    </div>
                  </div>
                  <div
                    className={`rounded-lg border p-2 ${
                      isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/60 border-slate-800'
                    }`}
                  >
                    <div className="text-xs font-bold tabular-nums text-emerald-400 pt-0.5">
                      {conn.metrics.tertiaryValue}
                    </div>
                    <div className="text-[10px] text-slate-400 leading-tight mt-1">
                      {isFr ? conn.metrics.tertiaryLabelFr : conn.metrics.tertiaryLabel}
                    </div>
                  </div>
                </div>

                {/* Posture & Compliance Line */}
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="text-slate-400">{conn.complianceTags.join(' · ')}</span>
                  <button
                    type="button"
                    onClick={() => handleToggleAutoRemediate(conn.id)}
                    className={`px-2 py-0.5 rounded border text-[10.5px] font-semibold cursor-pointer transition-colors ${
                      conn.autoRemediateEnabled
                        ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                        : 'bg-slate-950 border-slate-700 text-slate-400'
                    }`}
                  >
                    {conn.autoRemediateEnabled ? 'SOAR Auto-Revoke: ON' : 'SOAR Auto-Revoke: MANUAL'}
                  </button>
                </div>

                {/* Inline Configuration Drawer */}
                {isEditing && (
                  <form
                    onSubmit={handleSaveConfig}
                    className={`rounded-lg border p-3.5 space-y-2.5 text-xs ${
                      isSocLight
                        ? 'bg-slate-50 border-cyan-400'
                        : 'bg-slate-950 border-cyan-700/70'
                    }`}
                  >
                    <div className="flex items-center justify-between text-[11px] font-mono text-cyan-400 font-bold">
                      <span>{isFr ? 'CONFIGURATION CONNECTEUR' : 'CONNECTOR CONFIGURATION'}</span>
                      <button
                        type="button"
                        onClick={() => setEditingId(null)}
                        className="text-slate-400 hover:text-slate-200 cursor-pointer"
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                    <label className="block space-y-1">
                      <span className="text-[10.5px] font-mono text-slate-400">API Endpoint Host</span>
                      <input
                        type="url"
                        required
                        value={draftEndpoint}
                        onChange={(e) => setDraftEndpoint(e.target.value)}
                        className="w-full rounded-md bg-slate-900 border border-slate-700 px-2.5 py-1.5 text-[11px] font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                      />
                    </label>
                    <label className="block space-y-1">
                      <span className="text-[10.5px] font-mono text-slate-400">
                        Vault / mTLS Identity Reference (No Raw Secrets)
                      </span>
                      <input
                        type="text"
                        required
                        value={draftBinding}
                        onChange={(e) => setDraftBinding(e.target.value)}
                        className="w-full rounded-md bg-slate-900 border border-slate-700 px-2.5 py-1.5 text-[11px] font-mono text-purple-300 focus:outline-none focus:border-cyan-500"
                      />
                    </label>
                    <label className="block space-y-1">
                      <span className="text-[10.5px] font-mono text-slate-400">Safe / Org / Target Scope</span>
                      <input
                        type="text"
                        required
                        value={draftScope}
                        onChange={(e) => setDraftScope(e.target.value)}
                        className="w-full rounded-md bg-slate-900 border border-slate-700 px-2.5 py-1.5 text-[11px] font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                      />
                    </label>
                    <div className="grid grid-cols-3 gap-2">
                      <label className="block space-y-1">
                        <span className="text-[10px] font-mono text-slate-400">Auth</span>
                        <select
                          value={draftAuthMode}
                          onChange={(e) => setDraftAuthMode(e.target.value as AuthBindingMode)}
                          className="w-full rounded-md bg-slate-900 border border-slate-700 px-1.5 py-1 text-[10.5px] font-mono text-slate-100"
                        >
                          <option value="VAULT_OIDC_JWT">OIDC JWT</option>
                          <option value="MTLS_HSM_CERT">HSM mTLS</option>
                          <option value="SCOPED_PRINCIPAL_TOKEN">Scoped Token</option>
                        </select>
                      </label>
                      <label className="block space-y-1">
                        <span className="text-[10px] font-mono text-slate-400">Cadence</span>
                        <select
                          value={draftCadence}
                          onChange={(e) => setDraftCadence(e.target.value as SyncCadence)}
                          className="w-full rounded-md bg-slate-900 border border-slate-700 px-1.5 py-1 text-[10.5px] font-mono text-slate-100"
                        >
                          <option value="15s">15s RT</option>
                          <option value="60s">60s Std</option>
                          <option value="300s">5m Batch</option>
                        </select>
                      </label>
                      <label className="block space-y-1">
                        <span className="text-[10px] font-mono text-slate-400">Mode</span>
                        <select
                          value={draftEnforcement}
                          onChange={(e) => setDraftEnforcement(e.target.value as EnforcementPosture)}
                          className="w-full rounded-md bg-slate-900 border border-slate-700 px-1.5 py-1 text-[10.5px] font-mono text-slate-100"
                        >
                          <option value="FULL_ENFORCE">Enforce</option>
                          <option value="SELECTIVE_AUDIT">Selective</option>
                          <option value="VISIBILITY_ONLY">Visibility</option>
                        </select>
                      </label>
                    </div>
                    <div className="flex items-center justify-end gap-2 pt-1">
                      <button
                        type="button"
                        onClick={() => setEditingId(null)}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] font-semibold cursor-pointer"
                      >
                        Cancel
                      </button>
                      <button
                        type="submit"
                        className="px-3 py-1 rounded bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-[11px] font-bold cursor-pointer"
                      >
                        Save &amp; Re-Sync
                      </button>
                    </div>
                  </form>
                )}
              </div>

              {/* Action Buttons Footer */}
              <div className="pt-3 border-t border-slate-800/70 space-y-2">
                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    disabled={conn.status === 'SYNCING'}
                    onClick={() =>
                      triggerConnectorAction(
                        conn.id,
                        conn.id === 'cyberark'
                          ? 'CYBERARK_VAULT_ROTATE_SYNC'
                          : conn.id === 'wallix'
                            ? 'WALLIX_SESSION_OCR_SYNC'
                            : 'ILLUMIO_PCE_LABEL_RECONCILE',
                        conn.id === 'cyberark'
                          ? 'Verified OIDC workload JWT & synchronized Privilege Cloud / Conjur safe accounts.'
                          : conn.id === 'wallix'
                            ? 'Verified HSM mTLS handshake & reconciled WALLIX Bastion v3 OCR session rules.'
                            : 'Reconciled 2 drifted VEN labels & pushed Full Enforcement policy to 412 hosts.',
                        'ENFORCED'
                      )
                    }
                    className={`px-2.5 py-1.5 rounded-lg border text-[11px] font-bold inline-flex items-center justify-center gap-1.5 cursor-pointer transition-colors ${
                      isSocLight
                        ? 'bg-slate-100 hover:bg-slate-200 border-slate-300 text-slate-900'
                        : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-cyan-300'
                    }`}
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${conn.status === 'SYNCING' ? 'animate-spin' : ''}`} />
                    <span>
                      {conn.id === 'illumio'
                        ? isFr
                          ? 'Réconcilier VEN'
                          : 'Reconcile VENs'
                        : isFr
                          ? 'Tester & Synchro'
                          : 'Test & Sync'}
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() => openConfigEditor(conn)}
                    className={`px-2.5 py-1.5 rounded-lg border text-[11px] font-semibold inline-flex items-center justify-center gap-1.5 cursor-pointer transition-colors ${
                      isSocLight
                        ? 'bg-white hover:bg-slate-50 border-slate-300 text-slate-700'
                        : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-300'
                    }`}
                  >
                    <Settings2 className="w-3.5 h-3.5 text-slate-400" />
                    <span>{isFr ? 'Configurer' : 'Configure'}</span>
                  </button>
                </div>

                <div className="flex items-center justify-between text-[10.5px] font-mono text-slate-500">
                  <span>Last sync: {conn.lastSyncUtc}</span>
                  {onSelectApiPlatform && (
                    <button
                      type="button"
                      onClick={() => onSelectApiPlatform(conn.id)}
                      className="text-cyan-400 hover:text-cyan-300 font-semibold cursor-pointer"
                    >
                      {isFr ? 'Voir Payload API →' : 'Inspect API Payload →'}
                    </button>
                  )}
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Bottom Split: Cross-Connector PAM ↔ Illumio Microseg Bridge + Live Connector Audit Log */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Left (7 cols): PAM ↔ Illumio Policy Synchronization Bridge */}
        <div
          className={`xl:col-span-7 rounded-xl border p-5 space-y-4 ${
            isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/80 border-slate-800'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/70">
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-amber-400" />
              <h4 className="text-sm font-bold">
                {isFr
                  ? 'Pont Automatisé PAM (CyberArk / WALLIX) ↔ Micro-Segmentation (Illumio PCE)'
                  : 'Automated PAM (CyberArk / WALLIX) ↔ Microsegmentation (Illumio PCE) Sync Bridge'}
              </h4>
            </div>
            {onNavigateTab && (
              <button
                type="button"
                onClick={() => onNavigateTab('firewalls')}
                className="text-xs font-mono text-purple-400 hover:text-purple-300 inline-flex items-center gap-1 cursor-pointer"
              >
                <Network className="w-3.5 h-3.5" />
                <span>{isFr ? 'Synchro NSX-T & Avi (Flotte)' : 'Open NSX-T & Avi Fleet Sync →'}</span>
              </button>
            )}
          </div>

          <div className="space-y-3">
            {PAM_MICROSEG_BRIDGE_RULES.map((rule) => (
              <div
                key={rule.id}
                className={`rounded-lg border p-3.5 space-y-1.5 ${
                  isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/75 border-slate-800'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-bold text-amber-400">{rule.id}</span>
                    <span className="text-sky-300 font-semibold">{rule.sourcePam}</span>
                    <span className="text-slate-500">→</span>
                    <span className="text-emerald-300 font-semibold">{rule.targetMicroseg}</span>
                  </div>
                  <span className="text-cyan-400 tabular-nums font-bold">{rule.sla}</span>
                </div>
                <div className="text-xs font-semibold">
                  {isFr ? rule.triggerFr : rule.trigger}
                </div>
                <p className={`text-[11.5px] leading-relaxed ${isSocLight ? 'text-slate-600' : 'text-slate-400'}`}>
                  {isFr ? rule.enforcementFr : rule.enforcement}
                </p>
              </div>
            ))}
          </div>
        </div>

        {/* Right (5 cols): Live Connector Handshake & Policy Sync Audit Trail */}
        <div
          className={`xl:col-span-5 rounded-xl border p-5 space-y-4 ${
            isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/80 border-slate-800'
          }`}
        >
          <div className="flex items-center justify-between pb-3 border-b border-slate-800/70">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-cyan-400" />
              <h4 className="text-sm font-bold">
                {isFr ? 'Journal de Synchronisation Connecteurs' : 'Connector Sync & Handshake Audit Log'}
              </h4>
            </div>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              {auditLogs.length} events
            </span>
          </div>

          <div className="space-y-2.5 max-h-[340px] overflow-y-auto pr-1">
            {auditLogs.map((log) => (
              <div
                key={log.id}
                className={`rounded-lg border p-3 space-y-1 font-mono text-[11px] ${
                  isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/75 border-slate-800'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-400 tabular-nums">{log.timestampUtc}</span>
                  <span
                    className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                      log.outcome === 'ENFORCED'
                        ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-800'
                        : log.outcome === 'WARN'
                          ? 'bg-amber-950/80 text-amber-300 border border-amber-800'
                          : 'bg-cyan-950/80 text-cyan-300 border border-cyan-800'
                    }`}
                  >
                    {log.action}
                  </span>
                  <span className="text-slate-500 tabular-nums">{log.latencyMs}ms</span>
                </div>
                <div className="text-[11px] font-semibold text-slate-200">{log.connectorName}</div>
                <p className="text-[10.5px] font-sans text-slate-400 leading-relaxed">{log.detail}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
