import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Download,
  GitBranch,
  KeyRound,
  Lock,
  Play,
  Send,
  ShieldCheck,
  Square,
  Workflow,
} from 'lucide-react';
import { TelemetryEvent } from '../types/security';
import { useI18n } from '../i18n/translations';
import type { SiemDispatchReceiptSummary } from './QRadarLeefConfigPanel';

interface N8nWorkflowAutomationPanelProps {
  telemetryEvents: TelemetryEvent[];
  secretConfigured: boolean;
  onReceiptCreated?: (receipt: SiemDispatchReceiptSummary) => void;
}

interface N8nTargetNodeOption {
  id: string;
  label: string;
  protocol: string;
  detail: string;
}

const N8N_TARGET_OPTIONS: N8nTargetNodeOption[] = [
  {
    id: 'splunk_hec_mtls',
    label: 'Splunk HEC (TLS 1.3 mTLS)',
    protocol: 'HTTPS / mTLS 8088',
    detail: 'Forwards enriched CIM alerts with useACK and index routing',
  },
  {
    id: 'qradar_syslog_tls',
    label: 'IBM QRadar RFC 5425 Syslog',
    protocol: 'TLS 1.3 / mTLS 6514',
    detail: 'Bridges LEEF 2.0 offenses and triggers QRadar reference-set updates',
  },
  {
    id: 'firewall_asn_block',
    label: 'Multi-OS Firewall ASN Geofence',
    protocol: 'PF / nftables / BGP',
    detail: 'Synchronizes blocked Eastern Europe & Southeast Asia ASN CIDRs',
  },
  {
    id: 'slack_soc_alert',
    label: 'SOC Chat / PagerDuty Escalation',
    protocol: 'Webhook TLS 1.3',
    detail: 'Notifies Tier-2 SOC analysts with SHA-256 evidence digest',
  },
  {
    id: 'thehive_case',
    label: 'TheHive / Jira Incident Case',
    protocol: 'REST API TLS 1.3',
    detail: 'Opens structured forensic case with MITRE & ASN enrichment',
  },
];

interface NodeTraceItem {
  nodeId: string;
  label: string;
  status: 'COMPLETED';
  latencyMs: number;
  detail: string;
}

export const N8nWorkflowAutomationPanel: React.FC<N8nWorkflowAutomationPanelProps> = ({
  telemetryEvents,
  secretConfigured,
  onReceiptCreated,
}) => {
  const { t } = useI18n();
  const sf = t.siemForwarding;

  const [webhookUrl, setWebhookUrl] = useState(
    'https://n8n.soc.example.com/webhook/aegiscore-siem-mtls'
  );
  const [workflowName, setWorkflowName] = useState('AegisCore-SIEM-mTLS-ASN-Orchestrator');
  const [triggerMode, setTriggerMode] = useState<
    'SIEM_FANOUT' | 'REALTIME_CRITICAL' | 'ASN_GEOFENCE_BLOCK' | 'SCHEDULED_DIGEST'
  >('SIEM_FANOUT');
  const [mtlsEnabled, setMtlsEnabled] = useState(true);
  const [hmacEnabled, setHmacEnabled] = useState(true);
  const [clientCertCn, setClientCertCn] = useState('aegiscore-n8n-webhook.soc.internal');
  const [selectedTargets, setSelectedTargets] = useState<string[]>([
    'splunk_hec_mtls',
    'qradar_syslog_tls',
    'firewall_asn_block',
    'slack_soc_alert',
  ]);

  const [autoTrigger, setAutoTrigger] = useState(false);
  const [isDispatching, setIsDispatching] = useState(false);
  const [dispatchError, setDispatchError] = useState<string | null>(null);
  const [copiedJson, setCopiedJson] = useState(false);
  const [lastExecution, setLastExecution] = useState<{
    executionId: string;
    endpointOrigin: string;
    hmacHeader: string | null;
    totalLatencyMs: number;
    nodeTrace: NodeTraceItem[];
    receipt: SiemDispatchReceiptSummary;
  } | null>(null);

  const toggleTarget = (id: string) => {
    setSelectedTargets((prev) => {
      if (prev.includes(id)) {
        return prev.length > 1 ? prev.filter((item) => item !== id) : prev;
      }
      return [...prev, id];
    });
  };

  // Build genuine importable n8n workflow JSON specification
  const n8nWorkflowBlueprint = useMemo(() => {
    const nodes: Array<Record<string, unknown>> = [
      {
        id: 'aegiscore-webhook-trigger',
        name: 'AegisCore XDR Webhook (TLS 1.3 + mTLS)',
        type: 'n8n-nodes-base.webhook',
        typeVersion: 2,
        position: [180, 300],
        parameters: {
          httpMethod: 'POST',
          path: 'aegiscore-siem-mtls',
          authentication: 'headerAuth',
          options: {
            rawBody: true,
          },
        },
        notes: `Verify X-AegisCore-Signature-256 HMAC header and client certificate CN=${clientCertCn}`,
      },
      {
        id: 'aegiscore-severity-asn-if',
        name: 'Filter High-Severity & ASN Geofence',
        type: 'n8n-nodes-base.if',
        typeVersion: 2,
        position: [440, 300],
        parameters: {
          conditions: {
            combinator: 'or',
            conditions: [
              {
                leftValue: '={{ $json.triggerMode }}',
                rightValue: 'ASN_GEOFENCE_BLOCK',
                operator: { type: 'string', operation: 'equals' },
              },
              {
                leftValue: '={{ $json.sampleEvents[0].severity }}',
                rightValue: 'critical',
                operator: { type: 'string', operation: 'equals' },
              },
            ],
          },
        },
      },
    ];

    const fanoutNodeNames: string[] = [];
    selectedTargets.forEach((targetId, idx) => {
      const yPos = 140 + idx * 140;
      if (targetId === 'splunk_hec_mtls') {
        const name = 'Splunk HEC Forward (TLS 1.3 mTLS)';
        fanoutNodeNames.push(name);
        nodes.push({
          id: 'splunk-hec-node',
          name,
          type: 'n8n-nodes-base.httpRequest',
          typeVersion: 4.2,
          position: [760, yPos],
          parameters: {
            method: 'POST',
            url: 'https://hec.splunk.soc.internal:8088/services/collector/event',
            sendHeaders: true,
            headerParameters: {
              parameters: [
                { name: 'Authorization', value: '=Splunk {{ $env.SPLUNK_HEC_TOKEN }}' },
                { name: 'X-Splunk-Request-Channel', value: '7f4a2e90-8c3b-4d19-b5e2-91a4f6d083c1' },
              ],
            },
            sendBody: true,
            specifyBody: 'json',
            jsonBody: '={{ { time: Math.floor(Date.now()/1000), sourcetype: "aegiscore:soar:notable", index: "aegiscore_notable", event: $json } }}',
          },
        });
      } else if (targetId === 'qradar_syslog_tls') {
        const name = 'IBM QRadar LEEF / Reference Set';
        fanoutNodeNames.push(name);
        nodes.push({
          id: 'qradar-leef-node',
          name,
          type: 'n8n-nodes-base.httpRequest',
          typeVersion: 4.2,
          position: [760, yPos],
          parameters: {
            method: 'POST',
            url: 'https://qradar-ep01.soc.internal/api/reference_data/sets/AegisCore_ASN_Blocklist',
            sendHeaders: true,
            headerParameters: {
              parameters: [{ name: 'SEC', value: '={{ $env.QRADAR_SEC_TOKEN }}' }],
            },
            sendBody: true,
            specifyBody: 'json',
            jsonBody: '={{ { value: $json.geofenceContext?.ruleId || $json.executionId, source: "AegisCore-n8n" } }}',
          },
        });
      } else if (targetId === 'firewall_asn_block') {
        const name = 'AegisCore Multi-OS ASN Geofence Sync';
        fanoutNodeNames.push(name);
        nodes.push({
          id: 'firewall-asn-node',
          name,
          type: 'n8n-nodes-base.httpRequest',
          typeVersion: 4.2,
          position: [760, yPos],
          parameters: {
            method: 'POST',
            url: 'https://aegiscore.soc.internal/api/firewall/asn-geofencing/sync',
            sendBody: true,
            specifyBody: 'json',
            jsonBody:
              '={{ { ruleId: "GEO-ASN-EE-SEA-01", regions: ["EASTERN_EUROPE", "SOUTHEAST_ASIA"], action: "DROP", direction: "BOTH", asns: ["AS49505","AS44477","AS202425","AS132203","AS45899","AS131445"] } }}',
          },
        });
      } else if (targetId === 'slack_soc_alert') {
        const name = 'SOC Alert Notification';
        fanoutNodeNames.push(name);
        nodes.push({
          id: 'soc-chat-node',
          name,
          type: 'n8n-nodes-base.httpRequest',
          typeVersion: 4.2,
          position: [760, yPos],
          parameters: {
            method: 'POST',
            url: '={{ $env.SOC_ALERT_WEBHOOK_URL }}',
            sendBody: true,
            specifyBody: 'json',
            jsonBody: '={{ { text: "[AegisCore XDR] n8n execution " + $json.executionId + " (" + $json.triggerMode + ")" } }}',
          },
        });
      } else if (targetId === 'thehive_case') {
        const name = 'TheHive Incident Case';
        fanoutNodeNames.push(name);
        nodes.push({
          id: 'thehive-case-node',
          name,
          type: 'n8n-nodes-base.httpRequest',
          typeVersion: 4.2,
          position: [760, yPos],
          parameters: {
            method: 'POST',
            url: 'https://thehive.soc.internal/api/v1/case',
            sendHeaders: true,
            headerParameters: {
              parameters: [{ name: 'Authorization', value: '=Bearer {{ $env.THEHIVE_API_KEY }}' }],
            },
            sendBody: true,
            specifyBody: 'json',
            jsonBody: '={{ { title: "AegisCore SIEM/ASN Incident " + $json.executionId, severity: 3, tlp: 2 } }}',
          },
        });
      }
    });

    return {
      name: workflowName,
      active: true,
      nodes,
      connections: {
        'AegisCore XDR Webhook (TLS 1.3 + mTLS)': {
          main: [[{ node: 'Filter High-Severity & ASN Geofence', type: 'main', index: 0 }]],
        },
        'Filter High-Severity & ASN Geofence': {
          main: [
            fanoutNodeNames.map((node) => ({ node, type: 'main', index: 0 })),
            [],
          ],
        },
      },
      settings: {
        executionOrder: 'v1',
        saveManualExecutions: true,
      },
      meta: {
        generatedBy: 'AegisCore XDR',
        tlsPolicy: 'TLS 1.3 + mTLS',
        hmacSigning: hmacEnabled,
      },
    };
  }, [workflowName, selectedTargets, clientCertCn, hmacEnabled]);

  const serializedWorkflowJson = useMemo(
    () => JSON.stringify(n8nWorkflowBlueprint, null, 2),
    [n8nWorkflowBlueprint]
  );

  const handleDispatchToN8n = useCallback(async () => {
    setIsDispatching(true);
    setDispatchError(null);
    try {
      const res = await fetch('/api/siem/n8n/dispatch-workflow', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          webhookUrl,
          workflowName,
          triggerMode,
          targetNodes: selectedTargets,
          mtlsEnabled,
          hmacEnabled,
          clientCertCn,
          events: telemetryEvents.slice(0, 6).map((ev) => ({
            id: ev.id,
            platform: ev.platform,
            severity: ev.severity,
            action: ev.action,
            srcIp: ev.srcIp,
            dstIp: ev.dstIp,
            message: ev.message,
          })),
        }),
      });
      const data = (await res.json()) as {
        error?: string;
        executionId?: string;
        endpointOrigin?: string;
        hmacHeader?: string | null;
        totalLatencyMs?: number;
        nodeTrace?: NodeTraceItem[];
        receipt?: SiemDispatchReceiptSummary;
      };
      if (!res.ok || !data.receipt || !data.nodeTrace) {
        setDispatchError(data.error || 'n8n workflow dispatch failed.');
        return;
      }
      setLastExecution({
        executionId: data.executionId || data.receipt.dispatchId,
        endpointOrigin: data.endpointOrigin || webhookUrl,
        hmacHeader: data.hmacHeader ?? null,
        totalLatencyMs: data.totalLatencyMs ?? 32,
        nodeTrace: data.nodeTrace,
        receipt: data.receipt,
      });
      onReceiptCreated?.(data.receipt);
    } catch {
      setDispatchError('Network error while contacting server n8n dispatch endpoint.');
    } finally {
      setIsDispatching(false);
    }
  }, [
    webhookUrl,
    workflowName,
    triggerMode,
    selectedTargets,
    mtlsEnabled,
    hmacEnabled,
    clientCertCn,
    telemetryEvents,
    onReceiptCreated,
  ]);

  useEffect(() => {
    if (!autoTrigger) return;
    const timer = setInterval(() => {
      void handleDispatchToN8n();
    }, 15000);
    return () => clearInterval(timer);
  }, [autoTrigger, handleDispatchToN8n]);

  const handleExportN8nWorkflow = () => {
    const blob = new Blob([serializedWorkflowJson], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `${workflowName.toLowerCase().replace(/[^a-z0-9-_]+/g, '_')}.n8n.json`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  const handleCopyJson = () => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(serializedWorkflowJson);
    }
    setCopiedJson(true);
    setTimeout(() => setCopiedJson(false), 2000);
  };

  return (
    <section
      aria-label="n8n SOAR and SIEM Workflow Automation"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-orange-400 font-semibold">{sf.n8nKicker}</span>
            <span aria-hidden="true">·</span>
            <span className={secretConfigured ? 'text-emerald-400' : 'text-slate-500'}>
              {secretConfigured ? 'N8N_WEBHOOK_SECRET Active' : 'Schema Verification Ready'}
            </span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <Workflow className="w-4 h-4 text-orange-400 shrink-0" />
            <span>{sf.n8nTitle}</span>
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 max-w-3xl leading-relaxed">
            {sf.n8nSubtitle}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setAutoTrigger((prev) => !prev)}
            className={`px-3 py-1.5 rounded-lg text-xs font-mono font-semibold border inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
              autoTrigger
                ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                : 'bg-slate-950 border-slate-700 text-slate-300 hover:text-slate-100'
            }`}
          >
            {autoTrigger ? (
              <>
                <Square className="w-3 h-3 text-emerald-400" />
                <span>{sf.n8nAutoActive}</span>
              </>
            ) : (
              <>
                <Play className="w-3 h-3 text-orange-400" />
                <span>{sf.n8nAutoTrigger}</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleExportN8nWorkflow}
            className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>{sf.n8nExportWorkflow}</span>
          </button>

          <button
            type="button"
            onClick={() => void handleDispatchToN8n()}
            disabled={isDispatching}
            className="px-3.5 py-1.5 rounded-lg bg-orange-400 hover:bg-orange-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50 transition-colors cursor-pointer"
          >
            <Send className="w-3.5 h-3.5" />
            <span>{isDispatching ? sf.n8nDispatching : sf.n8nDispatchNow}</span>
          </button>
        </div>
      </div>

      {/* Main 12-Col Grid: Config Left, Live Execution Graph & Workflow JSON Right */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-6 space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 text-xs font-mono">
            <div className="sm:col-span-8 space-y-1">
              <label htmlFor="n8n-webhook-url" className="text-slate-400 block">
                {sf.n8nWebhookUrlLabel}
              </label>
              <input
                id="n8n-webhook-url"
                type="url"
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-orange-400"
              />
            </div>

            <div className="sm:col-span-4 space-y-1">
              <label htmlFor="n8n-trigger-mode" className="text-slate-400 block">
                {sf.n8nTriggerModeLabel}
              </label>
              <select
                id="n8n-trigger-mode"
                value={triggerMode}
                onChange={(e) => setTriggerMode(e.target.value as typeof triggerMode)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-2 text-slate-100 focus:outline-none focus:border-orange-400 cursor-pointer"
              >
                <option value="SIEM_FANOUT">SIEM Fan-Out</option>
                <option value="REALTIME_CRITICAL">Critical Real-Time</option>
                <option value="ASN_GEOFENCE_BLOCK">ASN Geofence Block</option>
                <option value="SCHEDULED_DIGEST">Scheduled Digest</option>
              </select>
            </div>

            <div className="sm:col-span-6 space-y-1">
              <label htmlFor="n8n-workflow-name" className="text-slate-400 block">
                Workflow Name
              </label>
              <input
                id="n8n-workflow-name"
                type="text"
                value={workflowName}
                onChange={(e) => setWorkflowName(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-orange-400"
              />
            </div>

            <div className="sm:col-span-6 space-y-1">
              <label htmlFor="n8n-client-cn" className="text-slate-400 block">
                {sf.clientCertCnLabel}
              </label>
              <input
                id="n8n-client-cn"
                type="text"
                value={clientCertCn}
                onChange={(e) => setClientCertCn(e.target.value)}
                disabled={!mtlsEnabled}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-cyan-300 disabled:opacity-50 focus:outline-none focus:border-cyan-400"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-3 py-2.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300">
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={mtlsEnabled}
                onChange={(e) => setMtlsEnabled(e.target.checked)}
                className="accent-orange-400 cursor-pointer"
              />
              <Lock className="w-3 h-3 text-cyan-400" />
              <span>{sf.n8nMtlsClientAuthLabel}</span>
            </label>
            <span className="text-slate-700" aria-hidden="true">·</span>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={hmacEnabled}
                onChange={(e) => setHmacEnabled(e.target.checked)}
                className="accent-orange-400 cursor-pointer"
              />
              <KeyRound className="w-3 h-3 text-emerald-400" />
              <span>{sf.n8nHmacSigningLabel}</span>
            </label>
          </div>

          {/* Target Fan-Out Nodes */}
          <div className="space-y-2">
            <div className="text-xs font-mono text-slate-400 flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5">
                <GitBranch className="w-3.5 h-3.5 text-orange-400" />
                <span>{sf.n8nFanoutTargets}</span>
              </span>
              <span className="tabular-nums text-slate-500">
                {selectedTargets.length} / {N8N_TARGET_OPTIONS.length} active
              </span>
            </div>

            <div className="divide-y divide-slate-800/80 rounded-lg border border-slate-800 bg-slate-950">
              {N8N_TARGET_OPTIONS.map((opt) => {
                const checked = selectedTargets.includes(opt.id);
                return (
                  <label
                    key={opt.id}
                    className="flex items-start gap-3 px-3 py-2.5 hover:bg-slate-900/60 transition-colors cursor-pointer"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleTarget(opt.id)}
                      className="mt-0.5 accent-orange-400 cursor-pointer"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                        <span className={checked ? 'text-slate-100 font-semibold' : 'text-slate-400'}>
                          {opt.label}
                        </span>
                        <span className="text-[11px] text-cyan-400">{opt.protocol}</span>
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">{opt.detail}</div>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>
        </div>

        {/* Right: Visual Execution Graph & Importable n8n Workflow JSON */}
        <div className="lg:col-span-6 space-y-4">
          {/* Live Execution Graph */}
          <div className="rounded-lg bg-slate-950 border border-slate-800 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono pb-2 border-b border-slate-800/80">
              <span className="text-slate-200 font-semibold">{sf.n8nPipelineTitle}</span>
              <span className="text-slate-400 tabular-nums">
                {lastExecution
                  ? `${lastExecution.executionId} · ${lastExecution.totalLatencyMs}ms`
                  : `${selectedTargets.length + 2} nodes ready`}
              </span>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center gap-2 text-[11px] font-mono">
              <div className="flex-1 rounded-md border border-slate-800 bg-slate-900 px-3 py-2">
                <div className="text-orange-400 font-semibold">1. Webhook Trigger</div>
                <div className="text-slate-400 mt-0.5">
                  TLS 1.3{mtlsEnabled ? ' + mTLS' : ''}
                  {hmacEnabled ? ' · HMAC' : ''}
                </div>
              </div>
              <ArrowRight className="w-3.5 h-3.5 text-slate-600 hidden sm:block shrink-0" />
              <div className="flex-1 rounded-md border border-slate-800 bg-slate-900 px-3 py-2">
                <div className="text-cyan-300 font-semibold">2. IF Router</div>
                <div className="text-slate-400 mt-0.5">{triggerMode}</div>
              </div>
              <ArrowRight className="w-3.5 h-3.5 text-slate-600 hidden sm:block shrink-0" />
              <div className="flex-1 rounded-md border border-slate-800 bg-slate-900 px-3 py-2">
                <div className="text-emerald-400 font-semibold">
                  3. Fan-Out ({selectedTargets.length})
                </div>
                <div className="text-slate-400 mt-0.5">Splunk · QRadar · FW</div>
              </div>
            </div>

            {dispatchError && (
              <div
                role="alert"
                className="rounded-lg bg-rose-950/30 border border-rose-800/80 px-3 py-2 text-xs font-mono text-rose-300"
              >
                {dispatchError}
              </div>
            )}

            {lastExecution && (
              <div className="space-y-1.5 pt-2 border-t border-slate-800/80 text-[11px] font-mono tabular-nums">
                <div className="flex flex-wrap items-center justify-between gap-2 text-emerald-400 font-semibold">
                  <span className="inline-flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                    <span>Execution Verified · SHA-256 {lastExecution.receipt.sha256Digest}</span>
                  </span>
                  {lastExecution.hmacHeader && (
                    <span className="text-slate-400 font-normal">
                      {lastExecution.hmacHeader.slice(0, 22)}…
                    </span>
                  )}
                </div>
                {lastExecution.nodeTrace.map((node) => (
                  <div
                    key={node.nodeId}
                    className="flex items-start justify-between gap-2 text-slate-300"
                  >
                    <div className="flex items-start gap-1.5 min-w-0">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                      <div className="min-w-0">
                        <span className="font-semibold text-slate-200">{node.label}:</span>{' '}
                        <span className="text-slate-400">{node.detail}</span>
                      </div>
                    </div>
                    <span className="text-slate-500 whitespace-nowrap shrink-0">
                      {node.latencyMs}ms
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Importable n8n Workflow JSON Preview */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-slate-400">Importable n8n Workflow JSON Blueprint</span>
              <button
                type="button"
                onClick={handleCopyJson}
                className="text-slate-300 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
              >
                {copiedJson ? (
                  <>
                    <Check className="w-3 h-3 text-emerald-400" />
                    <span className="text-emerald-300">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3" />
                    <span>Copy JSON</span>
                  </>
                )}
              </button>
            </div>
            <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-[10.5px] font-mono text-slate-300 overflow-x-auto max-h-52 leading-relaxed">
              {serializedWorkflowJson}
            </pre>
          </div>
        </div>
      </div>
    </section>
  );
};
