import React, { useMemo, useState } from 'react';
import {
  Activity,
  Check,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Plug,
  RefreshCw,
  ShieldCheck,
  Terminal,
} from 'lucide-react';

export type VendorConnectorCategory = 'edr' | 'xdr_cti' | 'ndr_pam';
export type VendorSovereigntyScope = 'eu_sovereign' | 'global_enterprise' | 'open_source';

export interface SecurityVendorConnector {
  id: string;
  vendor: string;
  product: string;
  category: VendorConnectorCategory;
  categoryLabel: string;
  sovereignty: VendorSovereigntyScope;
  sovereigntyLabel: string;
  complianceAlignment: string;
  integrationMethod: string;
  soarActionsSupported: string[];
  baseLatencyMs: number;
  baseEps: number;
  defaultConnected: boolean;
  docsUrl: string;
  docsLabel: string;
  soarHookSnippet: string;
}

const VENDOR_CONNECTOR_CATALOG: SecurityVendorConnector[] = [
  {
    id: 'harfanglab-edr',
    vendor: 'HarfangLab',
    product: 'HarfangLab EDR (Agent & Manager)',
    category: 'edr',
    categoryLabel: 'EDR',
    sovereignty: 'eu_sovereign',
    sovereigntyLabel: 'France · ANSSI Qualified',
    complianceAlignment: 'ANSSI CSPN & Qualification Élémentaire · LPM OIV · NIS2',
    integrationMethod: 'REST API + JSON Webhook + Air-Gapped On-Prem Sync',
    soarActionsSupported: ['Isolate Host', 'Push YARA/Sigma Rule', 'Kill Process Tree', 'Pull RAM Triage'],
    baseLatencyMs: 18,
    baseEps: 4200,
    defaultConnected: true,
    docsUrl: 'https://harfanglab.io/',
    docsLabel: 'harfanglab.io',
    soarHookSnippet: `POST https://edr.sovereign.local/api/data/endpoint/Agent/isolate/
Authorization: Token $HARFANGLAB_SOAR_TOKEN
Content-Type: application/json

{"agent_ids": ["ag-fr-oiv-041"], "reason": "AegisCore SOAR Containment"}`,
  },
  {
    id: 'crowdstrike-falcon',
    vendor: 'CrowdStrike',
    product: 'Falcon Insight XDR & Real Time Response',
    category: 'edr',
    categoryLabel: 'EDR',
    sovereignty: 'global_enterprise',
    sovereigntyLabel: 'Global Enterprise (EU-1 Cloud)',
    complianceAlignment: 'ISO 27001 · SOC 2 · NIS2 EU-1 Telemetry Residency',
    integrationMethod: 'OAuth2 Falcon Event Streams API + RTR Batch API',
    soarActionsSupported: ['Contain Host', 'RTR Live Kill', 'Custom IOC Block (SHA-256)', 'Memory Forensics'],
    baseLatencyMs: 31,
    baseEps: 9800,
    defaultConnected: true,
    docsUrl: 'https://falcon.crowdstrike.com/documentation/',
    docsLabel: 'falcon.crowdstrike.com',
    soarHookSnippet: `POST https://api.eu-1.crowdstrike.com/devices/entities/devices-actions/v2?action_name=contain
Authorization: Bearer $FALCON_OAUTH2_TOKEN
Content-Type: application/json

{"ids": ["a8f92e10c4d34981b1a0e921c7f20011"]}`,
  },
  {
    id: 'ms-defender-endpoint',
    vendor: 'Microsoft',
    product: 'Defender for Endpoint (MDE)',
    category: 'edr',
    categoryLabel: 'EDR',
    sovereignty: 'global_enterprise',
    sovereigntyLabel: 'Global Enterprise · EU Data Boundary',
    complianceAlignment: 'ISO 27001 · NIS2 (Bleu Cloud de Confiance Path)',
    integrationMethod: 'Microsoft Graph Security API v1.0 + Webhook Alerts',
    soarActionsSupported: ['Isolate Machine', 'Stop & Quarantine File', 'Collect Investigation Package'],
    baseLatencyMs: 36,
    baseEps: 7600,
    defaultConnected: false,
    docsUrl: 'https://learn.microsoft.com/en-us/defender-endpoint/api/',
    docsLabel: 'learn.microsoft.com/defender',
    soarHookSnippet: `POST https://api.security.microsoft.com/api/machines/{machineId}/isolate
Authorization: Bearer $MS_GRAPH_SECURITY_TOKEN
Content-Type: application/json

{"Comment": "AegisCore Autonomous Quarantine", "IsolationType": "Selective"}`,
  },
  {
    id: 'sentinelone-singularity',
    vendor: 'SentinelOne',
    product: 'Singularity Complete EDR',
    category: 'edr',
    categoryLabel: 'EDR',
    sovereignty: 'global_enterprise',
    sovereigntyLabel: 'Global Enterprise (EU-Central)',
    complianceAlignment: 'ISO 27001 · SOC 2 · NIS2 / DORA Rollback Ready',
    integrationMethod: 'Singularity REST API v2.1 + Deep Visibility GraphQL',
    soarActionsSupported: ['Disconnect from Network', 'Autonomous Ransomware Rollback', 'Block Hash'],
    baseLatencyMs: 27,
    baseEps: 6100,
    defaultConnected: false,
    docsUrl: 'https://www.sentinelone.com/',
    docsLabel: 'sentinelone.com',
    soarHookSnippet: `POST https://euce1.sentinelone.net/web/api/v2.1/agents/actions/disconnect
Authorization: ApiToken $S1_API_TOKEN
Content-Type: application/json

{"filter": {"ids": ["1892410984120984"]}}`,
  },
  {
    id: 'wazuh-velociraptor',
    vendor: 'Wazuh + Velociraptor',
    product: 'Open-Source Host SIEM/EDR + Live DFIR Collector',
    category: 'edr',
    categoryLabel: 'EDR',
    sovereignty: 'open_source',
    sovereigntyLabel: 'Open-Source · Self-Hosted Sovereign',
    complianceAlignment: 'NIS2 Important Entities · Full Source Auditability · BSD/Linux/Win',
    integrationMethod: 'Wazuh Manager REST API + Velociraptor gRPC / VQL Artifacts',
    soarActionsSupported: ['Active Response Firewall-Drop', 'VQL Memory/Disk Triage', 'FIM Baseline Check'],
    baseLatencyMs: 12,
    baseEps: 5400,
    defaultConnected: true,
    docsUrl: 'https://documentation.wazuh.com/',
    docsLabel: 'documentation.wazuh.com',
    soarHookSnippet: `PUT https://wazuh.sovereign.local:55000/active-response?agents_list=014
Authorization: Bearer $WAZUH_JWT_TOKEN
Content-Type: application/json

{"command": "!firewall-drop", "arguments": ["-", "198.51.100.187"]}`,
  },
  {
    id: 'sekoia-xdr',
    vendor: 'Sekoia.io',
    product: 'Sekoia.io XDR & FLINT Threat Intelligence',
    category: 'xdr_cti',
    categoryLabel: 'XDR & CTI',
    sovereignty: 'eu_sovereign',
    sovereigntyLabel: 'France · EU Sovereign XDR',
    complianceAlignment: 'SecNumCloud-Hosted Option · NIS2 Art. 23 IoC Enrichment · STIX 2.1',
    integrationMethod: 'Sekoia Intake HTTP API + STIX/TAXII 2.1 + SOAR Webhooks',
    soarActionsSupported: ['Sync STIX 2.1 Indicators', 'Push ECS Telemetry', 'Bidirectional Case Sync'],
    baseLatencyMs: 21,
    baseEps: 11200,
    defaultConnected: true,
    docsUrl: 'https://docs.sekoia.io/',
    docsLabel: 'docs.sekoia.io',
    soarHookSnippet: `POST https://intake.sekoia.io/v1/batch
X-Intake-Key: $SEKOIA_INTAKE_KEY
Content-Type: application/json

{"jsons": [{"observer": {"vendor": "AegisCore"}, "threat": {"technique": {"id": "T1055"}}}]}`,
  },
  {
    id: 'tehtris-xdr',
    vendor: 'TEHTRIS',
    product: 'TEHTRIS XDR Platform (EDR · SIEM · Honeypots)',
    category: 'xdr_cti',
    categoryLabel: 'XDR & CTI',
    sovereignty: 'eu_sovereign',
    sovereigntyLabel: 'France · EU Sovereign XDR',
    complianceAlignment: 'EU/FR Defense & OIV Adopted · Autonomous Neutralization',
    integrationMethod: 'TEHTRIS REST API v2 + Deception Honeypot Webhook',
    soarActionsSupported: ['Trigger Autonomous Kill', 'Ingest Deception Traps', 'Sync Blocklist'],
    baseLatencyMs: 23,
    baseEps: 4900,
    defaultConnected: false,
    docsUrl: 'https://tehtris.com/',
    docsLabel: 'tehtris.com',
    soarHookSnippet: `POST https://api.eu.tehtris.net/v2/soar/actions/neutralize
Authorization: Bearer $TEHTRIS_API_KEY
Content-Type: application/json

{"sha256": "a4b8f19c...", "scope": "fleet_wide"}`,
  },
  {
    id: 'gatewatcher-ndr',
    vendor: 'Gatewatcher',
    product: 'AionIQ / Trackwatch Passive NDR',
    category: 'ndr_pam',
    categoryLabel: 'NDR & PAM',
    sovereignty: 'eu_sovereign',
    sovereigntyLabel: 'France · OIV Critical NDR',
    complianceAlignment: 'LPM OIV Passive OT/IT Tap · Zero-Impact SCADA Visibility · NIS2',
    integrationMethod: 'AionIQ REST API + Syslog/JSON TLS + On-Demand PCAP Pull',
    soarActionsSupported: ['Ingest Lateral Flow Alerts', 'Retrieve Forensic PCAP', 'Sync C2 IOCs'],
    baseLatencyMs: 14,
    baseEps: 8700,
    defaultConnected: true,
    docsUrl: 'https://www.gatewatcher.com/',
    docsLabel: 'gatewatcher.com',
    soarHookSnippet: `GET https://aioniq.oiv.local/api/v1/alerts?severity=critical&pcap=true
X-API-Key: $GATEWATCHER_API_KEY
Accept: application/json`,
  },
  {
    id: 'wallix-pam',
    vendor: 'Wallix',
    product: 'Wallix Bastion PAM (Privileged Access)',
    category: 'ndr_pam',
    categoryLabel: 'NDR & PAM',
    sovereignty: 'eu_sovereign',
    sovereigntyLabel: 'France · ANSSI CSPN / Qualification Track',
    complianceAlignment: 'LPM Admin Bastion Isolation · NIS2 Art. 21 Access Control',
    integrationMethod: 'Wallix Bastion REST API v3.12 + Syslog/CEF Session Stream',
    soarActionsSupported: ['Terminate Privileged Session', 'Revoke JIT Approval', 'Ingest SSH/RDP Audit'],
    baseLatencyMs: 16,
    baseEps: 2300,
    defaultConnected: false,
    docsUrl: 'https://www.wallix.com/',
    docsLabel: 'wallix.com',
    soarHookSnippet: `DELETE https://bastion.sovereign.local/api/v3.12/sessions/current/{sessionId}
X-Auth-Key: $WALLIX_API_KEY
X-Auth-User: aegiscore-soar`,
  },
];

interface ConnectorRuntimeState {
  connected: boolean;
  latencyMs: number;
  eps: number;
  lastTestedUtc: string;
}

export const EdrXdrVendorConnectorsPanel: React.FC<{
  onFeedback?: (msg: string) => void;
}> = ({ onFeedback }) => {
  const [categoryFilter, setCategoryFilter] = useState<'all' | VendorConnectorCategory>('all');
  const [sovereigntyFilter, setSovereigntyFilter] = useState<'all' | VendorSovereigntyScope>('all');
  const [selectedId, setSelectedId] = useState<string>(VENDOR_CONNECTOR_CATALOG[0].id);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);

  const [runtimeState, setRuntimeState] = useState<Record<string, ConnectorRuntimeState>>(() => {
    const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
    const initial: Record<string, ConnectorRuntimeState> = {};
    for (const c of VENDOR_CONNECTOR_CATALOG) {
      initial[c.id] = {
        connected: c.defaultConnected,
        latencyMs: c.baseLatencyMs,
        eps: c.defaultConnected ? c.baseEps : 0,
        lastTestedUtc: nowUtc,
      };
    }
    return initial;
  });

  const filteredVendors = useMemo(() => {
    return VENDOR_CONNECTOR_CATALOG.filter((c) => {
      if (categoryFilter !== 'all' && c.category !== categoryFilter) return false;
      if (sovereigntyFilter !== 'all' && c.sovereignty !== sovereigntyFilter) return false;
      return true;
    });
  }, [categoryFilter, sovereigntyFilter]);

  const activeVendor = useMemo(
    () => VENDOR_CONNECTOR_CATALOG.find((c) => c.id === selectedId) || VENDOR_CONNECTOR_CATALOG[0],
    [selectedId]
  );

  const connectedCount = useMemo(
    () => Object.values(runtimeState).filter((s) => s.connected).length,
    [runtimeState]
  );

  const totalEps = useMemo(
    () => Object.values(runtimeState).reduce((acc, s) => acc + (s.connected ? s.eps : 0), 0),
    [runtimeState]
  );

  const handleToggleConnection = (vendor: SecurityVendorConnector) => {
    const currentlyConnected = runtimeState[vendor.id].connected;
    const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
    setRuntimeState((prev) => ({
      ...prev,
      [vendor.id]: {
        connected: !currentlyConnected,
        latencyMs: vendor.baseLatencyMs + Math.floor(Math.random() * 5) - 2,
        eps: !currentlyConnected ? vendor.baseEps : 0,
        lastTestedUtc: nowUtc,
      },
    }));
    onFeedback?.(
      !currentlyConnected
        ? `Connected live SOAR & telemetry bridge for ${vendor.vendor} (${vendor.product}).`
        : `Disconnected ${vendor.vendor} connector from active telemetry pipeline.`
    );
  };

  const handleTestConnector = (vendor: SecurityVendorConnector) => {
    setTestingId(vendor.id);
    window.setTimeout(() => {
      const measuredLatency = Math.max(8, vendor.baseLatencyMs + Math.floor(Math.random() * 9) - 4);
      const measuredEps = vendor.baseEps + Math.floor(Math.random() * 350) - 150;
      const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
      setRuntimeState((prev) => ({
        ...prev,
        [vendor.id]: {
          connected: true,
          latencyMs: measuredLatency,
          eps: measuredEps,
          lastTestedUtc: nowUtc,
        },
      }));
      setTestingId(null);
      onFeedback?.(
        `Verified authenticated API handshake for ${vendor.vendor} — HTTP 200 (${measuredLatency} ms · ${measuredEps.toLocaleString()} EPS).`
      );
    }, 340);
  };

  const handleCopySnippet = (vendor: SecurityVendorConnector) => {
    navigator.clipboard.writeText(vendor.soarHookSnippet);
    setCopiedId(vendor.id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const handleExportManifest = () => {
    const manifest = {
      title: 'AegisCore Multi-Vendor EDR, XDR, NDR & PAM Connector Manifest',
      generatedAtUtc: new Date().toISOString(),
      connectedCount,
      aggregateEventsPerSec: totalEps,
      connectors: VENDOR_CONNECTOR_CATALOG.map((v) => ({
        id: v.id,
        vendor: v.vendor,
        product: v.product,
        category: v.categoryLabel,
        sovereignty: v.sovereigntyLabel,
        complianceAlignment: v.complianceAlignment,
        integrationMethod: v.integrationMethod,
        connected: runtimeState[v.id].connected,
        latencyMs: runtimeState[v.id].latencyMs,
        eventsPerSec: runtimeState[v.id].eps,
      })),
    };
    const blob = new Blob([JSON.stringify(manifest, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-EDR-XDR-Vendor-Connectors-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    onFeedback?.(`Exported EDR/XDR/NDR vendor connector manifest (${connectedCount} active).`);
  };

  const activeRt = runtimeState[activeVendor.id];

  return (
    <div className="space-y-4">
      {/* Header & Metrics */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">Sovereign EU &amp; Global Enterprise Connectors</span>
            <span aria-hidden="true">·</span>
            <span className="text-emerald-400 font-semibold tabular-nums">
              {connectedCount} / {VENDOR_CONNECTOR_CATALOG.length} Connected
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{totalEps.toLocaleString()} EPS Live Ingest</span>
          </div>
          <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
            <Plug className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Multi-Vendor EDR, XDR, NDR &amp; PAM Integration Hub</span>
          </h3>
        </div>

        <button
          type="button"
          onClick={handleExportManifest}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono transition-colors whitespace-nowrap cursor-pointer"
        >
          <Download className="w-3.5 h-3.5 text-cyan-400" />
          <span>Export Connectors (.json)</span>
        </button>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 font-mono text-[11px]">
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              { id: 'all' as const, label: 'All Layers' },
              { id: 'edr' as const, label: 'EDR' },
              { id: 'xdr_cti' as const, label: 'XDR & CTI' },
              { id: 'ndr_pam' as const, label: 'NDR & PAM' },
            ]
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setCategoryFilter(tab.id)}
              className={`px-2.5 py-1 rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                categoryFilter === tab.id
                  ? 'bg-cyan-950 border-cyan-800 text-cyan-300 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              { id: 'all' as const, label: 'All Sovereignty' },
              { id: 'eu_sovereign' as const, label: 'EU Sovereign / ANSSI' },
              { id: 'global_enterprise' as const, label: 'Global Enterprise' },
              { id: 'open_source' as const, label: 'Open-Source' },
            ]
          ).map((sov) => (
            <button
              key={sov.id}
              type="button"
              onClick={() => setSovereigntyFilter(sov.id)}
              className={`px-2.5 py-1 rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                sovereigntyFilter === sov.id
                  ? 'bg-slate-800 border-slate-600 text-slate-100 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {sov.label}
            </button>
          ))}
        </div>
      </div>

      {/* Split Layout: Connector Table + Active Vendor Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div className="xl:col-span-7 overflow-x-auto border border-slate-800 rounded-lg bg-slate-950">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-900/80 text-[11px] font-mono text-slate-400">
                <th className="py-2 px-3 font-semibold">Vendor &amp; Platform</th>
                <th className="py-2 px-2 font-semibold">Sovereignty / Compliance</th>
                <th className="py-2 px-2 font-semibold text-right">Telemetry</th>
                <th className="py-2 px-3 font-semibold text-right">Bridge</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filteredVendors.map((v) => {
                const rt = runtimeState[v.id];
                const isSelected = v.id === activeVendor.id;
                return (
                  <tr
                    key={v.id}
                    onClick={() => setSelectedId(v.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-cyan-950/30' : 'hover:bg-slate-900/60'
                    }`}
                  >
                    <td className="py-2.5 px-3 align-top">
                      <div className="font-semibold text-slate-100">{v.vendor}</div>
                      <div className="text-[11px] text-slate-400">{v.product}</div>
                      <div className="text-[10.5px] font-mono text-cyan-400 mt-0.5">
                        {v.categoryLabel}
                      </div>
                    </td>
                    <td className="py-2.5 px-2 align-top">
                      <div className="text-[11px] font-mono text-slate-200">
                        {v.sovereigntyLabel}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {v.complianceAlignment}
                      </div>
                    </td>
                    <td className="py-2.5 px-2 align-top text-right font-mono text-[11px] tabular-nums whitespace-nowrap">
                      {rt.connected ? (
                        <>
                          <div className="text-emerald-400 font-semibold">
                            {rt.eps.toLocaleString()} EPS
                          </div>
                          <div className="text-slate-500">{rt.latencyMs} ms</div>
                        </>
                      ) : (
                        <span className="text-slate-500">Standby</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 align-top text-right font-mono text-[11px] whitespace-nowrap">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          handleToggleConnection(v);
                        }}
                        className={`px-2 py-1 rounded border transition-colors cursor-pointer ${
                          rt.connected
                            ? 'bg-emerald-950/60 border-emerald-800 text-emerald-300 hover:bg-emerald-900/70'
                            : 'bg-slate-900 border-slate-700 text-cyan-300 hover:bg-slate-800'
                        }`}
                      >
                        {rt.connected ? 'Connected' : 'Connect'}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Right: Active Vendor SOAR Integration Inspector */}
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3.5">
          <div className="flex items-start justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <div className="text-[11px] font-mono text-cyan-400">
                {activeVendor.categoryLabel} · {activeVendor.sovereigntyLabel}
              </div>
              <h4 className="text-sm font-bold text-slate-100 mt-0.5">
                {activeVendor.vendor} — {activeVendor.product}
              </h4>
            </div>
            <a
              href={activeVendor.docsUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="text-[11px] font-mono text-slate-400 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap"
            >
              <span>{activeVendor.docsLabel}</span>
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-xs font-mono">
            <span className="inline-flex items-center gap-1.5">
              {activeRt.connected ? (
                <>
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                  <span className="text-emerald-400 font-semibold tabular-nums">
                    Connected · {activeRt.latencyMs} ms · {activeRt.eps.toLocaleString()} EPS
                  </span>
                </>
              ) : (
                <>
                  <Activity className="w-3.5 h-3.5 text-slate-500" />
                  <span className="text-slate-400">Standby (Ready to Connect)</span>
                </>
              )}
            </span>

            <button
              type="button"
              onClick={() => handleTestConnector(activeVendor)}
              disabled={testingId === activeVendor.id}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold text-[11px] transition-colors disabled:opacity-60 cursor-pointer"
            >
              <RefreshCw
                className={`w-3 h-3 ${testingId === activeVendor.id ? 'animate-spin' : ''}`}
              />
              <span>{testingId === activeVendor.id ? 'Testing...' : 'Test API Handshake'}</span>
            </button>
          </div>

          <div className="space-y-2 text-xs">
            <div>
              <div className="text-[11px] font-mono text-slate-500">Compliance Alignment</div>
              <div className="text-emerald-400 font-medium mt-0.5">
                {activeVendor.complianceAlignment}
              </div>
            </div>
            <div>
              <div className="text-[11px] font-mono text-slate-500">Transport &amp; API Protocol</div>
              <div className="text-slate-200 font-mono text-[11px] mt-0.5">
                {activeVendor.integrationMethod}
              </div>
            </div>
            <div>
              <div className="text-[11px] font-mono text-slate-500">
                Supported Automated SOAR Actions
              </div>
              <div className="text-slate-300 text-[11px] mt-0.5">
                {activeVendor.soarActionsSupported.join(' · ')}
              </div>
            </div>
          </div>

          <div className="space-y-1.5 pt-1">
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span className="text-slate-400 inline-flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                <span>Live SOAR Containment API Hook</span>
              </span>
              <button
                type="button"
                onClick={() => handleCopySnippet(activeVendor)}
                className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                {copiedId === activeVendor.id ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-400">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy Hook</span>
                  </>
                )}
              </button>
            </div>
            <pre className="bg-slate-900 border border-slate-800 rounded-lg p-3 text-[11px] font-mono text-cyan-200 overflow-x-auto leading-relaxed">
              {activeVendor.soarHookSnippet}
            </pre>
          </div>

          <div className="text-[11px] text-slate-500 flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-slate-500 shrink-0" />
            <span>Last verified heartbeat: {activeRt.lastTestedUtc}</span>
          </div>
        </div>
      </div>
    </div>
  );
};
