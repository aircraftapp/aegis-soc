import React, { useMemo, useRef, useState } from 'react';
import {
  Bot,
  CheckCircle2,
  Download,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Slash,
  UserCheck,
} from 'lucide-react';
import { DiagramExportButtons } from './DiagramExportButtons';
import { ArchimateModelSpec } from '../utils/diagramExporters';
import { useTheme } from '../context/ThemeContext';
import { useI18n } from '../i18n/translations';

interface NhiIdentityRecord {
  id: string;
  principal: string;
  identityType: 'AI_AGENT_MCP' | 'K8S_WORKLOAD_JWT' | 'CI_SERVICE_PRINCIPAL' | 'OT_API_TOKEN';
  vaultAuthority: 'CyberArk Conjur' | 'WALLIX One PAM' | 'Illumio PCE Scoped Key';
  illumioLabel: string;
  ttlMinutes: number;
  oauthScope: string;
  lastRotatedUtc: string;
  status: 'ACTIVE' | 'ROTATED' | 'REVOKED' | 'QUARANTINED';
  riskLevel: 'low' | 'elevated' | 'critical';
}

interface McpServerPolicy {
  id: string;
  serverName: string;
  transport: string;
  oauth21Auth: string;
  toolManifestSha256: string;
  pinIntegrity: 'VERIFIED' | 'DRIFT_BLOCKED';
  hitlApprovalRequired: boolean;
  allowedScopes: string;
  illumioSegment: string;
  callsPerHour: number;
}

const INITIAL_NHI_RECORDS: NhiIdentityRecord[] = [
  {
    id: 'NHI-MCP-01',
    principal: 'spiffe://aegiscore.eu/ns/soc-agents/sa/triage-copilot-v2',
    identityType: 'AI_AGENT_MCP',
    vaultAuthority: 'CyberArk Conjur',
    illumioLabel: 'Role:AI-Agent · App:SOC-MCP · Env:Prod',
    ttlMinutes: 15,
    oauthScope: 'mcp:siem.read mcp:threat.lookup',
    lastRotatedUtc: '11 mins ago',
    status: 'ACTIVE',
    riskLevel: 'low',
  },
  {
    id: 'NHI-MCP-02',
    principal: 'spiffe://aegiscore.eu/ns/soc-agents/sa/firewall-remediator',
    identityType: 'AI_AGENT_MCP',
    vaultAuthority: 'WALLIX One PAM',
    illumioLabel: 'Role:SOAR-Bot · App:Edge-PF · Env:Prod',
    ttlMinutes: 10,
    oauthScope: 'mcp:pf.table_write mcp:nsx.quarantine (HITL)',
    lastRotatedUtc: '4 mins ago',
    status: 'ACTIVE',
    riskLevel: 'elevated',
  },
  {
    id: 'NHI-K8S-03',
    principal: 'system:serviceaccount:payments:swift-settlement-worker',
    identityType: 'K8S_WORKLOAD_JWT',
    vaultAuthority: 'CyberArk Conjur',
    illumioLabel: 'Role:Worker · App:SWIFT-Core · Env:Prod',
    ttlMinutes: 30,
    oauthScope: 'db:pg16.rw hsm:pqc.sign',
    lastRotatedUtc: '22 mins ago',
    status: 'ACTIVE',
    riskLevel: 'low',
  },
  {
    id: 'NHI-CI-04',
    principal: 'svc-terraform-nsx-pipeline@aegiscore.eu',
    identityType: 'CI_SERVICE_PRINCIPAL',
    vaultAuthority: 'Illumio PCE Scoped Key',
    illumioLabel: 'Role:CI-Runner · App:NetOps-IaC · Env:Stage',
    ttlMinutes: 60,
    oauthScope: 'nsx:policy.plan illumio:pce.draft',
    lastRotatedUtc: '49 mins ago',
    status: 'ACTIVE',
    riskLevel: 'critical',
  },
];

const INITIAL_MCP_SERVERS: McpServerPolicy[] = [
  {
    id: 'mcp-pf-edge',
    serverName: 'pf-firewall-mcp.internal:8443',
    transport: 'Streamable HTTP + mTLS',
    oauth21Auth: 'OAuth 2.1 + PKCE + DPoP (RFC 9449)',
    toolManifestSha256: 'e3b0c44298fc1c14...855a',
    pinIntegrity: 'VERIFIED',
    hitlApprovalRequired: true,
    allowedScopes: 'pf.table_read, pf.table_quarantine',
    illumioSegment: 'App:Edge-PF -> Bastion-Only',
    callsPerHour: 142,
  },
  {
    id: 'mcp-nsx-avi',
    serverName: 'nsx-policy-mcp.internal:8443',
    transport: 'Streamable HTTP + mTLS',
    oauth21Auth: 'OAuth 2.1 + CyberArk Conjur JWT',
    toolManifestSha256: '4a7f209c11de8812...91b4',
    pinIntegrity: 'VERIFIED',
    hitlApprovalRequired: true,
    allowedScopes: 'nsx.dfw_tag, avi.waf_block_ip',
    illumioSegment: 'App:SDDC-NSX -> Tier0-Admin',
    callsPerHour: 89,
  },
  {
    id: 'mcp-siem-intel',
    serverName: 'siem-threat-mcp.internal:8443',
    transport: 'Streamable HTTP + mTLS',
    oauth21Auth: 'OAuth 2.1 + DPoP Read-Only',
    toolManifestSha256: '7d190ef34b2a99c1...c04f',
    pinIntegrity: 'VERIFIED',
    hitlApprovalRequired: false,
    allowedScopes: 'siem.query, cti.asn_lookup',
    illumioSegment: 'App:SOC-SIEM -> Read-Replica',
    callsPerHour: 618,
  },
  {
    id: 'mcp-thirdparty-plugin',
    serverName: 'unverified-ticketing-mcp.ext:443',
    transport: 'Streamable HTTP (Shadow Tool)',
    oauth21Auth: 'Static Bearer (Blocked by Policy)',
    toolManifestSha256: 'MISMATCH: tool prompt altered',
    pinIntegrity: 'DRIFT_BLOCKED',
    hitlApprovalRequired: true,
    allowedScopes: 'DENY ALL (Rug-Pull Guard)',
    illumioSegment: 'Role:Quarantine (Full Enforce)',
    callsPerHour: 0,
  },
];

export const AgenticMcpNhiPamPanel: React.FC = () => {
  const { isSocLight } = useTheme();
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [identities, setIdentities] = useState<NhiIdentityRecord[]>(INITIAL_NHI_RECORDS);
  const [mcpServers, setMcpServers] = useState<McpServerPolicy[]>(INITIAL_MCP_SERVERS);
  const [typeFilter, setTypeFilter] = useState<'ALL' | NhiIdentityRecord['identityType']>('ALL');
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const filteredIdentities = useMemo(
    () =>
      typeFilter === 'ALL'
        ? identities
        : identities.filter((item) => item.identityType === typeFilter),
    [identities, typeFilter]
  );

  const notify = (msg: string) => {
    setActionNotice(msg);
    window.setTimeout(() => setActionNotice(null), 3500);
  };

  const handleRotateNhi = (id: string) => {
    setIdentities((prev) =>
      prev.map((item) =>
        item.id === id
          ? { ...item, status: 'ROTATED', riskLevel: 'low', lastRotatedUtc: 'Just rotated' }
          : item
      )
    );
    notify(`Rotated ephemeral OAuth 2.1 / Conjur credential for ${id} (zero downtime).`);
  };

  const handleRevokeAndQuarantine = (id: string) => {
    setIdentities((prev) =>
      prev.map((item) =>
        item.id === id
          ? {
              ...item,
              status: 'QUARANTINED',
              riskLevel: 'low',
              illumioLabel: 'Role:Quarantine · Full Enforce',
            }
          : item
      )
    );
    notify(`Revoked token and pushed Illumio VEN Full Quarantine label for ${id}.`);
  };

  const toggleHitlGate = (serverId: string) => {
    setMcpServers((prev) =>
      prev.map((srv) =>
        srv.id === serverId
          ? { ...srv, hitlApprovalRequired: !srv.hitlApprovalRequired }
          : srv
      )
    );
  };

  const handleExportPolicyBundle = () => {
    const nowIso = new Date().toISOString();
    const bundle = {
      schema: 'AEGISCORE-AGENTIC-MCP-OAUTH21-NHI-PAM-V1',
      generatedUtc: nowIso,
      nhiGovernance: {
        ephemeralTtlCeilingMinutes: 30,
        zeroStaticApiKeysEnforced: true,
        identities,
      },
      mcpGatewayOAuth21: {
        requirePkceAndDpop: true,
        toolManifestSha256Pinning: true,
        servers: mcpServers,
      },
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-mcp-oauth21-nhi-pam-${nowIso.slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    notify('Exported Agentic MCP OAuth 2.1 & NHI PAM policy bundle (JSON).');
  };

  const activeCount = identities.filter((i) => i.status === 'ACTIVE' || i.status === 'ROTATED').length;
  const blockedDriftCount = mcpServers.filter((s) => s.pinIntegrity === 'DRIFT_BLOCKED').length;

  return (
    <div data-testid="agentic-mcp-nhi-pam-panel" className="space-y-6">
      {/* Header & Summary Strip */}
      <div
        className={`rounded-xl border p-5 space-y-4 ${
          isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/80 border-slate-800'
        }`}
      >
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div className="space-y-1">
            <div className="text-xs font-mono text-cyan-400 font-semibold">
              Agentic SOC Governance · MCP OAuth 2.1 (PKCE + DPoP) · Non-Human Identity (NHI) PAM
            </div>
            <h3 className="text-lg font-bold flex items-center gap-2">
              <Bot className="w-5 h-5 text-cyan-400 shrink-0" />
              <span>
                {isFr
                  ? 'Passerelle MCP OAuth 2.1 & Gouvernance PAM des Identités Non-Humaines (NHI)'
                  : 'Agentic SOC MCP OAuth 2.1 Gateway & Non-Human Identity (NHI) PAM Governance'}
              </span>
            </h3>
            <p className={`text-xs leading-relaxed max-w-3xl ${isSocLight ? 'text-slate-600' : 'text-slate-400'}`}>
              Govern machine identities, AI SOC agent tokens, and Model Context Protocol (MCP) tool servers with ephemeral CyberArk Conjur / WALLIX leases, SHA-256 tool-description pinning against rug-pull prompt injection, and Illumio VEN microsegmentation.
            </p>
          </div>
          <button
            type="button"
            onClick={handleExportPolicyBundle}
            className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export MCP + NHI Policy (JSON)</span>
          </button>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono text-xs">
          <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
            <div className="text-[10.5px] text-slate-400">Active Governed NHIs</div>
            <div className="text-lg font-bold text-cyan-300 tabular-nums mt-0.5">{activeCount}/{identities.length}</div>
            <div className="text-[10px] text-slate-500">Zero static long-lived keys</div>
          </div>
          <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
            <div className="text-[10.5px] text-slate-400">NHI-to-Human Ratio</div>
            <div className="text-lg font-bold text-amber-300 tabular-nums mt-0.5">92 : 1</div>
            <div className="text-[10px] text-slate-500">Auto-discovered via SPIFFE/JWT</div>
          </div>
          <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
            <div className="text-[10.5px] text-slate-400">MCP OAuth 2.1 Gateways</div>
            <div className="text-lg font-bold text-emerald-400 tabular-nums mt-0.5">
              {mcpServers.length - blockedDriftCount} Verified
            </div>
            <div className="text-[10px] text-slate-500">PKCE + DPoP sender-constrained</div>
          </div>
          <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
            <div className="text-[10.5px] text-slate-400">Tool Rug-Pull Guard</div>
            <div className="text-lg font-bold text-rose-400 tabular-nums mt-0.5">{blockedDriftCount} Blocked</div>
            <div className="text-[10px] text-slate-500">SHA-256 manifest pin enforced</div>
          </div>
        </div>

        {actionNotice && (
          <div className="rounded-lg bg-emerald-950/60 border border-emerald-700 px-3.5 py-2.5 text-xs font-mono text-emerald-200 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{actionNotice}</span>
          </div>
        )}
      </div>

      {/* Exportable SVG + ArchiMate 3.1 Diagram */}
      <div className="rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
          <span className="font-bold text-slate-200">
            Agentic SOC MCP OAuth 2.1 Gateway + CyberArk/WALLIX NHI Vault + Illumio VEN Architecture
          </span>
          <DiagramExportButtons
            svgRef={svgRef}
            filenameBase="aegiscore_agentic_mcp_oauth21_nhi_pam"
            svgBackground="#020617"
            svgTitle="Agentic SOC MCP OAuth 2.1 Gateway & Non-Human Identity PAM Architecture"
            compact
            testIdPrefix="mcp-nhi-export"
            getArchimateModel={(): ArchimateModelSpec => ({
              modelId: 'aegiscore-agentic-mcp-nhi-pam',
              modelName: 'Agentic SOC MCP OAuth 2.1 Gateway & NHI PAM Architecture',
              documentation:
                'Zero-Trust control plane governing autonomous SOC agents and non-human identities using OAuth 2.1 (PKCE + DPoP), SHA-256 MCP tool-manifest pinning, CyberArk Conjur / WALLIX One ephemeral secrets, and Illumio VEN host microsegmentation.',
              viewName: 'MCP OAuth 2.1 & NHI PAM Zero-Trust Topology',
              nodes: [
                {
                  id: 'soc-ai-agents',
                  name: '1. Autonomous SOC Agents (SPIFFE Workload ID)',
                  type: 'ApplicationComponent',
                  documentation: 'Triage and remediation agents authenticating with short-lived SPIFFE/JWT identities.',
                  x: 24,
                  y: 60,
                  w: 205,
                  h: 88,
                  fillRgb: [207, 250, 254],
                  lineRgb: [8, 145, 178],
                },
                {
                  id: 'mcp-oauth21-gw',
                  name: '2. MCP OAuth 2.1 Gateway & Rug-Pull Guard',
                  type: 'ApplicationService',
                  documentation: 'Enforces PKCE + DPoP sender-constrained tokens, SHA-256 tool manifest pinning, and 4-eyes HITL approval gates.',
                  x: 265,
                  y: 60,
                  w: 215,
                  h: 88,
                  fillRgb: [254, 243, 199],
                  lineRgb: [217, 119, 6],
                },
                {
                  id: 'nhi-pam-vault',
                  name: '3. CyberArk Conjur & WALLIX One NHI Vault',
                  type: 'SystemSoftware',
                  documentation: 'Issues 10–30 min JIT scoped credentials and immediately revokes compromised machine identities.',
                  x: 520,
                  y: 60,
                  w: 215,
                  h: 88,
                  fillRgb: [209, 250, 229],
                  lineRgb: [5, 150, 105],
                },
                {
                  id: 'illumio-mcp-servers',
                  name: '4. Illumio VEN Ringfenced MCP Tool Servers',
                  type: 'Node',
                  documentation: 'PF, NSX, and SIEM MCP servers isolated to gateway egress only with instant Full Quarantine fallback.',
                  x: 775,
                  y: 60,
                  w: 210,
                  h: 88,
                  fillRgb: [237, 233, 254],
                  lineRgb: [124, 58, 237],
                },
              ],
              relationships: [
                { id: 'mcp-r1', type: 'Serving', sourceId: 'soc-ai-agents', targetId: 'mcp-oauth21-gw', name: 'OAuth 2.1 + DPoP' },
                { id: 'mcp-r2', type: 'Triggering', sourceId: 'mcp-oauth21-gw', targetId: 'nhi-pam-vault', name: 'JIT Secret Lease (15m)' },
                { id: 'mcp-r3', type: 'Flow', sourceId: 'nhi-pam-vault', targetId: 'illumio-mcp-servers', name: 'Scoped mTLS Tool Call' },
              ],
            })}
          />
        </div>

        <svg
          ref={svgRef}
          viewBox="0 0 880 140"
          className="w-full h-auto"
          role="img"
          aria-label="Agentic SOC MCP OAuth 2.1 Gateway and Non-Human Identity PAM architecture diagram"
        >
          <rect x="2" y="2" width="876" height="136" rx="10" fill="#020617" stroke="#1e293b" strokeWidth="1.2" />
          <line x1="204" y1="70" x2="236" y2="70" stroke="#22d3ee" strokeWidth="2" />
          <line x1="428" y1="70" x2="460" y2="70" stroke="#fbbf24" strokeWidth="2" />
          <line x1="654" y1="70" x2="686" y2="70" stroke="#34d399" strokeWidth="2" />

          <rect x="16" y="26" width="188" height="88" rx="8" fill="#082f49" stroke="#22d3ee" strokeWidth="1.5" />
          <text x="28" y="46" fill="#67e8f9" fontSize="9.5" fontFamily="monospace" fontWeight="bold">1. AI SOC AGENTS</text>
          <text x="28" y="65" fill="#f8fafc" fontSize="10.5" fontFamily="monospace" fontWeight="bold">SPIFFE / K8s JWT</text>
          <text x="28" y="83" fill="#cbd5e1" fontSize="8.5" fontFamily="monospace">Triage &amp; SOAR Bots</text>
          <text x="28" y="100" fill="#94a3b8" fontSize="8.2" fontFamily="monospace">Zero Static Secrets</text>

          <rect x="236" y="26" width="192" height="88" rx="8" fill="#1c1917" stroke="#f59e0b" strokeWidth="1.5" />
          <text x="248" y="46" fill="#fbbf24" fontSize="9.5" fontFamily="monospace" fontWeight="bold">2. MCP OAUTH 2.1 GW</text>
          <text x="248" y="65" fill="#f8fafc" fontSize="10.5" fontFamily="monospace" fontWeight="bold">PKCE + DPoP + HITL</text>
          <text x="248" y="83" fill="#fde68a" fontSize="8.5" fontFamily="monospace">SHA-256 Tool Pin Guard</text>
          <text x="248" y="100" fill="#94a3b8" fontSize="8.2" fontFamily="monospace">Blocks Prompt Rug-Pulls</text>

          <rect x="460" y="26" width="194" height="88" rx="8" fill="#042f2e" stroke="#10b981" strokeWidth="1.5" />
          <text x="472" y="46" fill="#6ee7b7" fontSize="9.5" fontFamily="monospace" fontWeight="bold">3. NHI PAM VAULT</text>
          <text x="472" y="65" fill="#ecfdf5" fontSize="10.5" fontFamily="monospace" fontWeight="bold">Conjur + WALLIX One</text>
          <text x="472" y="83" fill="#a7f3d0" fontSize="8.5" fontFamily="monospace">10–30m Ephemeral TTL</text>
          <text x="472" y="100" fill="#94a3b8" fontSize="8.2" fontFamily="monospace">Instant Revoke / Rotate</text>

          <rect x="686" y="26" width="178" height="88" rx="8" fill="#1e1b4b" stroke="#a78bfa" strokeWidth="1.5" />
          <text x="698" y="46" fill="#c4b5fd" fontSize="9.5" fontFamily="monospace" fontWeight="bold">4. ILLUMIO VEN RING</text>
          <text x="698" y="65" fill="#f8fafc" fontSize="10.5" fontFamily="monospace" fontWeight="bold">MCP Tool Servers</text>
          <text x="698" y="83" fill="#ddd6fe" fontSize="8.5" fontFamily="monospace">PF · NSX · SIEM · EDR</text>
          <text x="698" y="100" fill="#94a3b8" fontSize="8.2" fontFamily="monospace">Full-Enforce Isolation</text>
        </svg>
      </div>

      {/* Section A: Non-Human Identity (NHI) Inventory & Live Revocation */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs font-mono font-bold text-slate-200 flex items-center gap-1.5">
            <KeyRound className="w-4 h-4 text-cyan-400" />
            <span>Non-Human Identity (NHI) Vault &amp; Workload Lease Registry</span>
          </div>
          <div className="flex flex-wrap items-center gap-1 p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            {(
              [
                ['ALL', 'All NHIs'],
                ['AI_AGENT_MCP', 'AI Agents (MCP)'],
                ['K8S_WORKLOAD_JWT', 'K8s JWTs'],
                ['CI_SERVICE_PRINCIPAL', 'CI Principals'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setTypeFilter(id)}
                className={`px-2.5 py-1 rounded-md cursor-pointer whitespace-nowrap ${
                  typeFilter === id
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto font-mono text-xs">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-950 border-b border-slate-800 text-[11px] text-slate-400">
                <th className="py-2.5 px-4">Principal / SPIFFE ID</th>
                <th className="py-2.5 px-4">PAM Authority &amp; TTL</th>
                <th className="py-2.5 px-4">Illumio Microseg Label</th>
                <th className="py-2.5 px-4">Status</th>
                <th className="py-2.5 px-4 text-right">Zero-Trust Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filteredIdentities.map((nhi) => (
                <tr key={nhi.id} className="hover:bg-slate-800/40">
                  <td className="py-3 px-4">
                    <div className="font-bold text-slate-100">{nhi.id}</div>
                    <div className="text-[10.5px] text-cyan-300 break-all">{nhi.principal}</div>
                    <div className="text-[10px] text-slate-400 mt-0.5">Scopes: {nhi.oauthScope}</div>
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    <div className="text-slate-200">{nhi.vaultAuthority}</div>
                    <div className="text-[10px] text-slate-400 tabular-nums">
                      TTL {nhi.ttlMinutes}m · {nhi.lastRotatedUtc}
                    </div>
                  </td>
                  <td className="py-3 px-4 text-[11px] text-amber-300">{nhi.illumioLabel}</td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    <span
                      className={`font-bold ${
                        nhi.status === 'QUARANTINED' || nhi.status === 'REVOKED'
                          ? 'text-rose-400'
                          : nhi.riskLevel === 'critical'
                            ? 'text-amber-300'
                            : 'text-emerald-400'
                      }`}
                    >
                      {nhi.status}
                    </span>
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleRotateNhi(nhi.id)}
                        className="px-2.5 py-1 rounded bg-slate-950 hover:bg-slate-800 border border-cyan-700/70 text-cyan-300 text-[10.5px] inline-flex items-center gap-1 cursor-pointer"
                      >
                        <RefreshCw className="w-3 h-3" />
                        <span>Rotate</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => handleRevokeAndQuarantine(nhi.id)}
                        className="px-2.5 py-1 rounded bg-rose-950/70 hover:bg-rose-900 border border-rose-700 text-rose-200 text-[10.5px] inline-flex items-center gap-1 cursor-pointer"
                      >
                        <Slash className="w-3 h-3" />
                        <span>Revoke + VEN Isolate</span>
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Section B: MCP OAuth 2.1 Server Registry & Tool Manifest Pinning */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-2">
          <div className="text-xs font-mono font-bold text-slate-200 flex items-center gap-1.5">
            <Lock className="w-4 h-4 text-emerald-400" />
            <span>Model Context Protocol (MCP) OAuth 2.1 Tool Gateway Registry</span>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            SHA-256 Tool Description Pinning + Human-in-the-Loop (HITL)
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 p-4 font-mono text-xs">
          {mcpServers.map((srv) => {
            const blocked = srv.pinIntegrity === 'DRIFT_BLOCKED';
            return (
              <div
                key={srv.id}
                className={`p-4 rounded-xl border space-y-2.5 ${
                  blocked
                    ? 'bg-rose-950/25 border-rose-800/80'
                    : 'bg-slate-950 border-slate-800'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-bold text-slate-100">{srv.serverName}</div>
                    <div className="text-[10.5px] text-slate-400">
                      {srv.transport} · {srv.oauth21Auth}
                    </div>
                  </div>
                  <span
                    className={`text-[10.5px] font-bold inline-flex items-center gap-1 shrink-0 ${
                      blocked ? 'text-rose-400' : 'text-emerald-400'
                    }`}
                  >
                    {blocked ? (
                      <ShieldAlert className="w-3.5 h-3.5" />
                    ) : (
                      <ShieldCheck className="w-3.5 h-3.5" />
                    )}
                    <span>{blocked ? 'DRIFT BLOCKED' : 'PIN VERIFIED'}</span>
                  </span>
                </div>

                <div className="text-[10.5px] text-slate-300 space-y-0.5">
                  <div>
                    <span className="text-slate-500">Manifest Pin:</span>{' '}
                    <span className={blocked ? 'text-rose-300' : 'text-cyan-300'}>
                      {srv.toolManifestSha256}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">Scopes:</span> {srv.allowedScopes}
                  </div>
                  <div>
                    <span className="text-slate-500">Illumio Segment:</span>{' '}
                    <span className="text-amber-300">{srv.illumioSegment}</span>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800 flex items-center justify-between gap-2 text-[11px]">
                  <span className="text-slate-400 tabular-nums">{srv.callsPerHour} calls/hr</span>
                  <button
                    type="button"
                    onClick={() => toggleHitlGate(srv.id)}
                    className={`px-2.5 py-1 rounded border inline-flex items-center gap-1.5 cursor-pointer ${
                      srv.hitlApprovalRequired
                        ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                        : 'bg-slate-900 border-slate-700 text-slate-300'
                    }`}
                  >
                    <UserCheck className="w-3 h-3" />
                    <span>{srv.hitlApprovalRequired ? 'HITL Gate: ON' : 'HITL Gate: OFF'}</span>
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
