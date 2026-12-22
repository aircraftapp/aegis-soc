import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Check,
  CheckCircle2,
  Copy,
  Database,
  Download,
  FileCode2,
  FileJson,
  Filter,
  Lock,
  Radio,
  Search,
  Send,
  Server,
  Shield,
  Terminal,
} from 'lucide-react';
import { EdrSensor, FirewallNode, TelemetryEvent } from '../types/security';
import { QRadarLeefConfigPanel } from './QRadarLeefConfigPanel';
import { SplunkHecConfigCard } from './SplunkHecConfigCard';
import { N8nWorkflowAutomationPanel } from './N8nWorkflowAutomationPanel';
import { AnssiNis2LpmSoftwareHub } from './AnssiNis2LpmSoftwareHub';
import { EnterpriseStackAndIamPamMatrix } from './EnterpriseStackAndIamPamMatrix';
import { ObservabilityTelemetryIntegrationsHub } from './ObservabilityTelemetryIntegrationsHub';
import { useI18n } from '../i18n/translations';

interface SiemIntegrationHubProps {
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  onNavigateTab?: (tab: any) => void;
}

type SiemCategory = 'ALL' | 'commercial' | 'open_source';
type MinSeverity = 'all' | 'medium' | 'high' | 'critical';
type SiemWireFormat =
  | 'HEC_JSON'
  | 'LEEF_2_0'
  | 'ASIM_JSON'
  | 'UDM_JSON'
  | 'ECS_NDJSON'
  | 'CEF_0_1'
  | 'WAZUH_JSON'
  | 'OPENSEARCH_NDJSON'
  | 'GELF_1_1'
  | 'OTLP_JSON'
  | 'N8N_WEBHOOK_JSON'
  | 'NETCOOL_OMNIBUS_JSON'
  | 'CISO_ASSISTANT_GRC_JSON';

interface SiemConnectorDefinition {
  id: string;
  name: string;
  vendor: string;
  category: 'commercial' | 'open_source';
  license: string;
  format: SiemWireFormat;
  formatLabel: string;
  fileExtension: string;
  defaultTransport: 'HTTPS / TLS 1.3' | 'Syslog RFC 5425 (mTLS 6514)' | 'OTLP / gRPC TLS';
  endpointPattern: string;
  envVarName: string;
  queryLanguage: string;
  description: string;
  huntingQuery: string;
  pipelineConfig: string;
  defaultEnabled: boolean;
}

interface DispatchReceipt {
  dispatchId: string;
  dispatchedAtUtc: string;
  siemId: string;
  siemName: string;
  category: 'commercial' | 'open_source';
  format: string;
  transport: string;
  eventCount: number;
  payloadBytes: number;
  sha256Digest: string;
  mode: 'LIVE_CREDENTIAL_READY' | 'SCHEMA_VERIFIED_SANDBOX';
}

const SIEM_CONNECTORS: SiemConnectorDefinition[] = [
  {
    id: 'splunk',
    name: 'Splunk Enterprise & Splunk Cloud',
    vendor: 'Cisco / Splunk',
    category: 'commercial',
    license: 'Commercial Enterprise',
    format: 'HEC_JSON',
    formatLabel: 'Splunk HEC JSON (CIM)',
    fileExtension: 'json',
    defaultTransport: 'HTTPS / TLS 1.3',
    endpointPattern: 'https://hec.splunk.internal:8088/services/collector/event',
    envVarName: 'SPLUNK_HEC_TOKEN',
    queryLanguage: 'SPL (Search Processing Language)',
    description:
      'Streams normalized multi-OS firewall, EDR, and PQC tunnel alerts to Splunk HTTP Event Collector with CIM Network_Traffic and Intrusion_Detection field mapping.',
    huntingQuery: `index=aegiscore sourcetype="aegiscore:xdr:telemetry" severity IN ("critical","high")
| stats count as alert_count, values(platform) as engines, dc(sourceIp) as distinct_sources by action, protocol
| where alert_count >= 1
| sort - alert_count`,
    pipelineConfig: `[aegiscore:xdr:telemetry]
KV_MODE = json
TIME_PREFIX = "time":
SHOULD_LINEMERGE = false
TRANSFORMS-cim = aegiscore_cim_network_traffic`,
    defaultEnabled: true,
  },
  {
    id: 'qradar',
    name: 'IBM QRadar SIEM',
    vendor: 'IBM Security',
    category: 'commercial',
    license: 'Commercial Enterprise',
    format: 'LEEF_2_0',
    formatLabel: 'IBM LEEF v2.0 (RFC 5425)',
    fileExtension: 'leef',
    defaultTransport: 'Syslog RFC 5425 (mTLS 6514)',
    endpointPattern: 'tls://qradar-collector.internal:6514 (DSM Universal LEEF)',
    envVarName: 'QRADAR_SEC_TOKEN',
    queryLanguage: 'AQL (Ariel Query Language)',
    description:
      'Formats live AegisCore detections into native IBM LEEF 2.0 tab-delimited events for automatic QRadar Offense chaining and DSM parsing across perimeter and OT nodes.',
    huntingQuery: `SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS event_time,
       sourceip, destinationip, QIDNAME(qid) AS event_name, severity, magnitude
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'AegisCore XDR'
  AND severity >= 7
ORDER BY starttime DESC LAST 24 HOURS`,
    pipelineConfig: `# QRadar Log Source Identifier: AegisCore-XDR-Primary
# Protocol: TLS Syslog (RFC 5425) Port 6514
# Format: LEEF:2.0|AegisCore|XDR-Command|4.2|<EventID>|0x09|...`,
    defaultEnabled: true,
  },
  {
    id: 'sentinel',
    name: 'Microsoft Sentinel',
    vendor: 'Microsoft Azure',
    category: 'commercial',
    license: 'Commercial Cloud SIEM',
    format: 'ASIM_JSON',
    formatLabel: 'Azure Monitor DCR / ASIM JSON',
    fileExtension: 'json',
    defaultTransport: 'HTTPS / TLS 1.3',
    endpointPattern: 'https://<dce>.ingest.monitor.azure.com/dataCollectionRules/<dcr-id>/streams/Custom-AegisCoreXdr_CL',
    envVarName: 'SENTINEL_DCR_IMMUTABLE_ID',
    queryLanguage: 'KQL (Kusto Query Language)',
    description:
      'Pushes structured ASIM-aligned security telemetry into Microsoft Sentinel Data Collection Rules for cross-cloud Defender XDR correlation and automated Logic Apps.',
    huntingQuery: `AegisCoreXdr_CL
| where TimeGenerated > ago(24h)
| where EventSeverity in ("Critical", "High")
| summarize AlertCount = count(), Engines = make_set(DeviceVendor) by SrcIpAddr, DstIpAddr, DvcAction
| order by AlertCount desc`,
    pipelineConfig: `{
  "streamDeclarations": {
    "Custom-AegisCoreXdr_CL": {
      "columns": ["TimeGenerated", "EventVendor", "EventSeverity", "SrcIpAddr", "DstIpAddr", "DvcAction", "EventMessage"]
    }
  }
}`,
    defaultEnabled: true,
  },
  {
    id: 'secops',
    name: 'Google SecOps (Chronicle)',
    vendor: 'Google Cloud Security',
    category: 'commercial',
    license: 'Commercial Cloud SIEM',
    format: 'UDM_JSON',
    formatLabel: 'Chronicle UDM JSON',
    fileExtension: 'json',
    defaultTransport: 'HTTPS / TLS 1.3',
    endpointPattern: 'https://malachiteingestion-pa.googleapis.com/v2/unstructuredlogentries:batchCreate',
    envVarName: 'GOOGLE_SECOPS_API_KEY',
    queryLanguage: 'YARA-L 2.0',
    description:
      'Maps firewall blocks, EDR process trees, and Darktrace/Nozomi anomalies into Chronicle Unified Data Model (UDM) entities for petabyte-scale retrospective hunting.',
    huntingQuery: `rule aegiscore_high_severity_perimeter_spike {
  meta:
    author = "AegisCore SOC"
    severity = "HIGH"
  events:
    $e.metadata.vendor_name = "AegisCore"
    $e.security_result.severity = /HIGH|CRITICAL/
    $ip = $e.principal.ip
  match:
    $ip over 15m
  condition:
    #e >= 3
}`,
    pipelineConfig: `# Chronicle Forwarder / UDM Ingestion Mapping
# metadata.product_name = "AegisCore XDR"
# metadata.event_type   = "NETWORK_CONNECTION" | "STATUS_UPDATE"`,
    defaultEnabled: false,
  },
  {
    id: 'sekoia',
    name: 'Sekoia.io SOC Platform',
    vendor: 'Sekoia.io (EU Sovereign)',
    category: 'commercial',
    license: 'Commercial · EU SecNumCloud Path',
    format: 'ECS_NDJSON',
    formatLabel: 'Sekoia Intake ECS JSON',
    fileExtension: 'ndjson',
    defaultTransport: 'HTTPS / TLS 1.3',
    endpointPattern: 'https://intake.sekoia.io/plain/batch',
    envVarName: 'SEKOIA_INTAKE_KEY',
    queryLanguage: 'Sigma / STIX 2.1 Correlation',
    description:
      'Sovereign European SIEM & CTI intake forwarding ECS-normalized events directly for NIS2 / ANSSI RéCyF incident correlation and automated playbook triggers.',
    huntingQuery: `title: AegisCore Critical Perimeter Block Spike
status: production
logsource:
  product: aegiscore_xdr
detection:
  selection:
    event.severity|gte: 70
    event.outcome: "failure"
  condition: selection`,
    pipelineConfig: `# Sekoia.io HTTPS Intake Header
# Authorization: Bearer $SEKOIA_INTAKE_KEY
# Intake-Format: ecs-1.12 / application/x-ndjson`,
    defaultEnabled: false,
  },
  {
    id: 'exabeam_logrhythm',
    name: 'Exabeam / LogRhythm NextGen',
    vendor: 'Exabeam · LogRhythm',
    category: 'commercial',
    license: 'Commercial Enterprise',
    format: 'CEF_0_1',
    formatLabel: 'ArcSight / Common Event Format (CEF)',
    fileExtension: 'cef',
    defaultTransport: 'Syslog RFC 5425 (mTLS 6514)',
    endpointPattern: 'tls://siem-syslog.internal:6514 (CEF v0.1 / TLS)',
    envVarName: 'EXABEAM_INGEST_TOKEN',
    queryLanguage: 'CEF Key-Value / UEBA Risk Rules',
    description:
      'Emits standardized CEF v0.1 records compatible with Exabeam Fusion, LogRhythm, OpenText ArcSight, and legacy enterprise syslog collectors over mTLS.',
    huntingQuery: `deviceVendor="AegisCore" AND deviceProduct="XDR" AND severity>=7
| stats count by src, dst, act, cs1Label`,
    pipelineConfig: `# CEF Wire Format:
# CEF:0|AegisCore|XDR|4.2|<SignatureID>|<Name>|<Severity>|src=<ip> dst=<ip> act=<action>`,
    defaultEnabled: false,
  },
  {
    id: 'wazuh',
    name: 'Wazuh SIEM & XDR',
    vendor: 'Wazuh Inc. (Open Source)',
    category: 'open_source',
    license: 'GPL-2.0 Open Source',
    format: 'WAZUH_JSON',
    formatLabel: 'Wazuh Manager JSON Decoder',
    fileExtension: 'ndjson',
    defaultTransport: 'Syslog RFC 5425 (mTLS 6514)',
    endpointPattern: 'tls://wazuh-manager.internal:1514 (/var/ossec/logs/aegiscore.json)',
    envVarName: 'WAZUH_API_TOKEN',
    queryLanguage: 'Wazuh XML Rules & OpenSearch Dashboards',
    description:
      'Open-source SIEM/XDR integration feeding JSON events directly into Wazuh Manager decoders with ready-to-paste XML rule IDs for NIS2/PCI-DSS compliance mapping.',
    huntingQuery: `<group name="aegiscore,firewall,nis2,">
  <rule id="100810" level="12">
    <decoded_as>json</decoded_as>
    <field name="integration">aegiscore_xdr</field>
    <field name="severity">critical</field>
    <description>AegisCore Critical Alert: $(message) from $(srcip)</description>
    <mitre><id>T1190</id></mitre>
  </rule>
</group>`,
    pipelineConfig: `<localfile>
  <log_format>json</log_format>
  <location>/var/log/aegiscore/siem-forward.ndjson</location>
</localfile>`,
    defaultEnabled: true,
  },
  {
    id: 'elastic',
    name: 'Elastic Security (ELK Stack)',
    vendor: 'Elastic',
    category: 'open_source',
    license: 'Elastic License / Apache-2.0 Beats',
    format: 'ECS_NDJSON',
    formatLabel: 'Elastic ECS 8.x Bulk NDJSON',
    fileExtension: 'ndjson',
    defaultTransport: 'HTTPS / TLS 1.3',
    endpointPattern: 'https://elasticsearch.internal:9200/logs-aegiscore.xdr-default/_bulk',
    envVarName: 'ELASTIC_SIEM_API_KEY',
    queryLanguage: 'EQL (Event Query Language) & KQL',
    description:
      'Generates Elastic Common Schema (ECS) 8.x bulk NDJSON payloads ready for Elasticsearch _bulk API, Logstash, or Elastic Agent custom log pipelines.',
    huntingQuery: `sequence by source.ip with maxspan=10m
  [network where event.dataset == "aegiscore.xdr" and event.severity >= 70]
  [process where event.action == "QUARANTINE"]`,
    pipelineConfig: `input { http { port => 8443 ssl => true codec => "json" } }
output {
  elasticsearch {
    hosts => ["https://elasticsearch.internal:9200"]
    data_stream => true
    data_stream_dataset => "aegiscore.xdr"
  }
}`,
    defaultEnabled: true,
  },
  {
    id: 'opensearch',
    name: 'OpenSearch Security Analytics',
    vendor: 'OpenSearch Project (Linux Foundation)',
    category: 'open_source',
    license: 'Apache-2.0 Permissive Open Source',
    format: 'OPENSEARCH_NDJSON',
    formatLabel: 'OpenSearch Bulk NDJSON + Sigma',
    fileExtension: 'ndjson',
    defaultTransport: 'HTTPS / TLS 1.3',
    endpointPattern: 'https://opensearch.internal:9200/aegiscore-security-alerts/_bulk',
    envVarName: 'OPENSEARCH_SIEM_TOKEN',
    queryLanguage: 'OpenSearch PPL & Sigma Detectors',
    description:
      '100% Apache-2.0 open-source SIEM pipeline compatible with OpenSearch Security Analytics Sigma detectors, Data Prepper, and sovereign European cluster deployments.',
    huntingQuery: `source=aegiscore-security-alerts
| where severity IN ('critical', 'high')
| stats count() as hits by platform, action, source_ip
| sort - hits`,
    pipelineConfig: `aegiscore-pipeline:
  source: { http: { path: "/aegiscore/ingest", ssl: true } }
  sink:
    - opensearch:
        hosts: ["https://opensearch.internal:9200"]
        index: "aegiscore-security-alerts"`,
    defaultEnabled: false,
  },
  {
    id: 'graylog',
    name: 'Graylog Open',
    vendor: 'Graylog',
    category: 'open_source',
    license: 'Open Source / SSPL',
    format: 'GELF_1_1',
    formatLabel: 'GELF 1.1 JSON (HTTP/TLS)',
    fileExtension: 'json',
    defaultTransport: 'HTTPS / TLS 1.3',
    endpointPattern: 'https://graylog.internal:12201/gelf',
    envVarName: 'GRAYLOG_GELF_TOKEN',
    queryLanguage: 'Graylog Lucene Query & Pipeline Rules',
    description:
      'Serializes telemetry into Graylog Extended Log Format (GELF 1.1) with custom `_platform`, `_action`, and `_src_ip` attributes for Graylog Streams and alerting.',
    huntingQuery: `source:aegiscore-xdr AND (_severity:critical OR _severity:high) AND _action:(BLOCK OR QUARANTINE)`,
    pipelineConfig: `rule "route_aegiscore_critical"
when
  has_field("aegiscore_event_id") && to_string($message.severity) == "critical"
then
  route_to_stream(name: "AegisCore Critical Incidents");
end`,
    defaultEnabled: false,
  },
  {
    id: 'otlp_vector',
    name: 'ClickHouse + Vector / OTLP Open SIEM',
    vendor: 'CNCF OpenTelemetry · Datadog Vector',
    category: 'open_source',
    license: 'Apache-2.0 / MPL-2.0 Open Source',
    format: 'OTLP_JSON',
    formatLabel: 'OTLP/HTTP Log Records JSON',
    fileExtension: 'json',
    defaultTransport: 'OTLP / gRPC TLS',
    endpointPattern: 'https://otel-collector.internal:4318/v1/logs',
    envVarName: 'OTLP_SIEM_AUTH_TOKEN',
    queryLanguage: 'ClickHouse SQL & Vector VRL',
    description:
      'Vendor-neutral OpenTelemetry Log Protocol (OTLP) stream for ultra-high-throughput ClickHouse, Apache Metron, or Vector-backed sovereign security data lakes.',
    huntingQuery: `SELECT toStartOfHour(Timestamp) AS hr, SeverityText, count() AS alerts
FROM otel_logs
WHERE ServiceName = 'aegiscore-xdr' AND SeverityNumber >= 17
GROUP BY hr, SeverityText
ORDER BY hr DESC`,
    pipelineConfig: `[sources.aegiscore_otlp]
type = "opentelemetry"
[sinks.clickhouse_siem]
type = "clickhouse"
inputs = ["aegiscore_otlp"]
table = "otel_logs"`,
    defaultEnabled: false,
  },
  {
    id: 'n8n',
    name: 'n8n SOAR & SIEM Workflow Orchestrator',
    vendor: 'n8n GmbH (Fair-Code / Self-Hosted)',
    category: 'open_source',
    license: 'Sustainable Use License · Self-Hosted',
    format: 'N8N_WEBHOOK_JSON',
    formatLabel: 'n8n Signed Webhook JSON (mTLS)',
    fileExtension: 'json',
    defaultTransport: 'HTTPS / TLS 1.3',
    endpointPattern: 'https://n8n.soc.example.com/webhook/aegiscore-siem-mtls',
    envVarName: 'N8N_WEBHOOK_SECRET',
    queryLanguage: 'n8n Expression & JS Filter Nodes',
    description:
      'Triggers automated n8n workflows over TLS 1.3 mTLS with HMAC-SHA-256 verification to enrich threat alerts, fan out to Splunk HEC and QRadar, and push ASN geofencing rules.',
    huntingQuery: `// n8n Code / IF Node Filter Expression
return items.filter((item) =>
  ['critical', 'high'].includes(item.json.severity) ||
  item.json.triggerMode === 'ASN_GEOFENCE_BLOCK'
);`,
    pipelineConfig: `# n8n Webhook Trigger Headers:
# X-AegisCore-Signature-256: sha256=<HMAC-SHA-256($N8N_WEBHOOK_SECRET)>
# TLS: TLS 1.3 + Mutual Certificate Auth (CN=aegiscore-n8n-webhook.soc.internal)`,
    defaultEnabled: true,
  },
  {
    id: 'netcool_omnibus',
    name: 'IBM Tivoli Netcool/OMNIbus (ObjectServer)',
    vendor: 'IBM (Cloud Pak for AIOps / Netcool)',
    category: 'commercial',
    license: 'Commercial Enterprise Telco / NOC',
    format: 'NETCOOL_OMNIBUS_JSON',
    formatLabel: 'Netcool/OMNIbus alerts.status Probe JSON',
    fileExtension: 'json',
    defaultTransport: 'HTTPS / TLS 1.3',
    endpointPattern: 'https://netcool-probe.noc.internal:8443/probe/webhook/aegiscore',
    envVarName: 'IBM_NETCOOL_PROBE_TOKEN',
    queryLanguage: 'ObjectServer SQL (alerts.status)',
    description:
      'Correlates carrier-grade firewall, BGP/RPKI, and SOC alerts directly into IBM Tivoli Netcool/OMNIbus ObjectServer (alerts.status) with deduplication Tally keys and AIOps Impact enrichment.',
    huntingQuery: `SELECT Serial, Identifier, Node, AlertGroup, Severity, Tally, Summary
FROM alerts.status
WHERE Manager = 'AegisCore-XDR-Probe' AND Severity >= 4
ORDER BY LastOccurrence DESC;`,
    pipelineConfig: `# Netcool/OMNIbus Message Bus / Syslog Probe Rules (aegiscore_xdr.rules)
@Manager    = "AegisCore-XDR-Probe"
@Node       = $srcIp
@AlertGroup = $platform
@AlertKey   = $action + ":" + $dstIp
@Severity   = lookup($severity, aegiscore_sev_table)
@Identifier = @Node + " " + @AlertGroup + " " + @AlertKey + " " + @Type`,
    defaultEnabled: true,
  },
  {
    id: 'ciso_assistant',
    name: 'CISO Assistant (Intuitem GRC)',
    vendor: 'Intuitem (Open-Source EU GRC)',
    category: 'open_source',
    license: 'MIT / Open-Source + Enterprise',
    format: 'CISO_ASSISTANT_GRC_JSON',
    formatLabel: 'CISO Assistant Evidence & Risk API JSON',
    fileExtension: 'json',
    defaultTransport: 'HTTPS / TLS 1.3',
    endpointPattern: 'https://ciso-assistant.grc.internal/api/evidences/aegiscore-sync/',
    envVarName: 'CISO_ASSISTANT_API_TOKEN',
    queryLanguage: 'REST API v1 & EBIOS RM / NIS2 / DORA Mapping',
    description:
      'Continuously syncs certified audit logs, SHA-256 forensic custody receipts, and blocked ASN/firewall controls into CISO Assistant to automate ISO 27001, NIS2, DORA, and EBIOS RM risk evidence.',
    huntingQuery: `GET /api/applied-controls/?framework=NIS2&status=active&source=aegiscore-xdr
Authorization: Token $CISO_ASSISTANT_API_TOKEN
Accept: application/json`,
    pipelineConfig: `# CISO Assistant Automated Evidence Sync (ciso-assistant-sync.yaml)
endpoint: https://ciso-assistant.grc.internal/api/evidences/
frameworks: [ISO-27001-2022, NIS2-EU, DORA-ICT, EBIOS-RM]
attach_sha256_custody_seal: true
sync_interval_minutes: 15`,
    defaultEnabled: true,
  },
];

const SEVERITY_RANK: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 1,
};

const formatTelemetryForSiem = (
  connector: SiemConnectorDefinition,
  events: TelemetryEvent[]
): string => {
  const sample = events.slice(0, 6);
  const nowIso = new Date().toISOString();

  switch (connector.format) {
    case 'HEC_JSON':
      return sample
        .map((ev) =>
          JSON.stringify({
            time: Math.floor(Date.now() / 1000),
            host: ev.device || 'aegiscore-xdr-01.eu',
            source: 'aegiscore:perimeter',
            sourcetype: 'aegiscore:xdr:telemetry',
            index: 'aegiscore',
            event: {
              event_id: ev.id,
              timestamp: ev.timestamp,
              platform: ev.platform,
              severity: ev.severity,
              action: ev.action,
              source_ip: ev.srcIp,
              source_port: ev.srcPort,
              destination_ip: ev.dstIp,
              destination_port: ev.dstPort,
              protocol: ev.proto,
              message: ev.message,
            },
          })
        )
        .join('\n');

    case 'LEEF_2_0':
      return sample
        .map((ev) => {
          const sevNum = ev.severity === 'critical' ? 10 : ev.severity === 'high' ? 8 : ev.severity === 'medium' ? 5 : 2;
          return `LEEF:2.0|AegisCore|XDR-Command|4.2|${ev.action}|0x09|devTime=${nowIso}\tsrc=${ev.srcIp}\tsrcPort=${ev.srcPort}\tdst=${ev.dstIp}\tdstPort=${ev.dstPort}\tproto=${ev.proto}\tsev=${sevNum}\tcat=${ev.platform}\taction=${ev.action}\tmsg=${ev.message.replace(/[\t\r\n]/g, ' ')}`;
        })
        .join('\n');

    case 'CEF_0_1':
      return sample
        .map((ev) => {
          const sevNum = ev.severity === 'critical' ? 10 : ev.severity === 'high' ? 8 : ev.severity === 'medium' ? 5 : 2;
          const cleanMsg = ev.message.replace(/[|\\=\r\n]/g, ' ').slice(0, 120);
          return `CEF:0|AegisCore|XDR-Command|4.2|${ev.id}|${cleanMsg}|${sevNum}|src=${ev.srcIp} spt=${ev.srcPort} dst=${ev.dstIp} dpt=${ev.dstPort} proto=${ev.proto} act=${ev.action} cs1Label=Engine cs1=${ev.platform}`;
        })
        .join('\n');

    case 'ASIM_JSON':
      return JSON.stringify(
        sample.map((ev) => ({
          TimeGenerated: nowIso,
          EventVendor: 'AegisCore',
          EventProduct: 'XDR Command Center',
          EventSchema: 'NetworkSession',
          EventSeverity: ev.severity.toUpperCase(),
          DvcAction: ev.action,
          SrcIpAddr: ev.srcIp,
          SrcPortNumber: ev.srcPort,
          DstIpAddr: ev.dstIp,
          DstPortNumber: ev.dstPort,
          NetworkProtocol: ev.proto,
          DeviceVendor: ev.platform,
          EventMessage: ev.message,
        })),
        null,
        2
      );

    case 'UDM_JSON':
      return JSON.stringify(
        {
          entries: sample.map((ev) => ({
            metadata: {
              event_timestamp: nowIso,
              vendor_name: 'AegisCore',
              product_name: 'AegisCore XDR',
              product_event_type: ev.platform,
              event_type: 'NETWORK_CONNECTION',
            },
            principal: { ip: [ev.srcIp], port: ev.srcPort },
            target: { ip: [ev.dstIp], port: ev.dstPort },
            network: { ip_protocol: ev.proto },
            security_result: [
              {
                severity: ev.severity.toUpperCase(),
                action: [ev.action === 'BLOCK' || ev.action === 'QUARANTINE' ? 'BLOCK' : 'ALLOW'],
                summary: ev.message,
              },
            ],
          })),
        },
        null,
        2
      );

    case 'WAZUH_JSON':
      return sample
        .map((ev) =>
          JSON.stringify({
            timestamp: nowIso,
            integration: 'aegiscore_xdr',
            aegiscore_id: ev.id,
            device: ev.device,
            platform: ev.platform,
            severity: ev.severity,
            action: ev.action,
            srcip: ev.srcIp,
            srcport: ev.srcPort,
            dstip: ev.dstIp,
            dstport: ev.dstPort,
            protocol: ev.proto,
            message: ev.message,
          })
        )
        .join('\n');

    case 'ECS_NDJSON':
    case 'OPENSEARCH_NDJSON':
      return sample
        .flatMap((ev) => [
          JSON.stringify({
            index: {
              _index:
                connector.format === 'OPENSEARCH_NDJSON'
                  ? 'aegiscore-security-alerts'
                  : 'logs-aegiscore.xdr-default',
            },
          }),
          JSON.stringify({
            '@timestamp': nowIso,
            ecs: { version: '8.11.0' },
            event: {
              id: ev.id,
              dataset: 'aegiscore.xdr',
              action: ev.action.toLowerCase(),
              severity: ev.severity === 'critical' ? 95 : ev.severity === 'high' ? 75 : ev.severity === 'medium' ? 50 : 20,
            },
            source: { ip: ev.srcIp, port: ev.srcPort },
            destination: { ip: ev.dstIp, port: ev.dstPort },
            network: { transport: ev.proto.toLowerCase() },
            observer: { product: ev.platform, hostname: ev.device },
            message: ev.message,
          }),
        ])
        .join('\n');

    case 'GELF_1_1':
      return JSON.stringify(
        sample.map((ev) => ({
          version: '1.1',
          host: ev.device || 'aegiscore-xdr-01.eu',
          short_message: ev.message,
          timestamp: Date.now() / 1000,
          level: ev.severity === 'critical' ? 2 : ev.severity === 'high' ? 3 : ev.severity === 'medium' ? 4 : 6,
          _aegiscore_event_id: ev.id,
          _platform: ev.platform,
          _severity: ev.severity,
          _action: ev.action,
          _src_ip: ev.srcIp,
          _dst_ip: ev.dstIp,
          _protocol: ev.proto,
        })),
        null,
        2
      );

    case 'OTLP_JSON':
      return JSON.stringify(
        {
          resourceLogs: [
            {
              resource: {
                attributes: [
                  { key: 'service.name', value: { stringValue: 'aegiscore-xdr' } },
                ],
              },
              scopeLogs: [
                {
                  logRecords: sample.map((ev) => ({
                    timeUnixNano: String(Date.now() * 1_000_000),
                    severityText: ev.severity.toUpperCase(),
                    severityNumber: ev.severity === 'critical' ? 21 : ev.severity === 'high' ? 17 : 13,
                    body: { stringValue: ev.message },
                    attributes: [
                      { key: 'aegiscore.platform', value: { stringValue: ev.platform } },
                      { key: 'aegiscore.action', value: { stringValue: ev.action } },
                      { key: 'source.address', value: { stringValue: ev.srcIp } },
                      { key: 'destination.address', value: { stringValue: ev.dstIp } },
                      { key: 'network.protocol.name', value: { stringValue: ev.proto } },
                    ],
                  })),
                },
              ],
            },
          ],
        },
        null,
        2
      );

    case 'N8N_WEBHOOK_JSON':
      return JSON.stringify(
        {
          source: 'aegiscore-xdr',
          workflowTrigger: 'SIEM_FANOUT',
          tlsPolicy: 'TLS_1_3_MTLS',
          dispatchedAtUtc: nowIso,
          events: sample.map((ev) => ({
            id: ev.id,
            platform: ev.platform,
            severity: ev.severity,
            action: ev.action,
            srcIp: ev.srcIp,
            dstIp: ev.dstIp,
            proto: ev.proto,
            message: ev.message,
          })),
        },
        null,
        2
      );

    case 'NETCOOL_OMNIBUS_JSON':
      return JSON.stringify(
        {
          ObjectServer: 'NCOMS_PRIMARY',
          Table: 'alerts.status',
          ProbeManager: 'AegisCore-XDR-Probe',
          Records: sample.map((ev) => ({
            Identifier: `${ev.srcIp}:${ev.platform}:${ev.action}:${ev.dstIp}`,
            Node: ev.device || ev.srcIp,
            NodeAlias: ev.srcIp,
            Manager: 'AegisCore-XDR-Probe',
            Agent: ev.platform,
            AlertGroup: 'AegisCore_XDR_Perimeter',
            AlertKey: `${ev.action}:${ev.proto}:${ev.dstPort}`,
            Severity: ev.severity === 'critical' ? 5 : ev.severity === 'high' ? 4 : ev.severity === 'medium' ? 3 : 2,
            Type: 1,
            Summary: `[${ev.action}] ${ev.srcIp}:${ev.srcPort} -> ${ev.dstIp}:${ev.dstPort} (${ev.proto}) — ${ev.message}`,
            FirstOccurrence: Math.floor(Date.now() / 1000),
            LastOccurrence: Math.floor(Date.now() / 1000),
          })),
        },
        null,
        2
      );

    case 'CISO_ASSISTANT_GRC_JSON':
      return JSON.stringify(
        {
          connector: 'aegiscore-xdr-grc-bridge',
          exportedAtUtc: nowIso,
          frameworks: ['NIS2', 'DORA', 'ISO-27001:2022', 'EBIOS-RM'],
          evidenceBatch: sample.map((ev) => ({
            external_ref: ev.id,
            control_domain: ev.action === 'BLOCK' || ev.action === 'QUARANTINE' ? 'Perimeter Containment & Detection' : 'Continuous Security Monitoring',
            risk_level: ev.severity.toUpperCase(),
            asset_engine: ev.platform,
            summary: ev.message,
            network_tuple: `${ev.srcIp}:${ev.srcPort} -> ${ev.dstIp}:${ev.dstPort} (${ev.proto})`,
            attestation_status: 'VERIFIED_TELEMETRY',
          })),
        },
        null,
        2
      );
  }
};

export const SiemIntegrationHub: React.FC<SiemIntegrationHubProps> = ({
  telemetryEvents,
  firewalls,
  edrSensors,
  onNavigateTab,
}) => {
  const { t } = useI18n();
  const [categoryFilter, setCategoryFilter] = useState<SiemCategory>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string>('splunk');
  const [enabledConnectors, setEnabledConnectors] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(SIEM_CONNECTORS.map((c) => [c.id, c.defaultEnabled]))
  );
  const [minSeverityBySiem, setMinSeverityBySiem] = useState<Record<string, MinSeverity>>(() =>
    Object.fromEntries(SIEM_CONNECTORS.map((c) => [c.id, 'high']))
  );
  const [transportBySiem, setTransportBySiem] = useState<Record<string, string>>(() =>
    Object.fromEntries(SIEM_CONNECTORS.map((c) => [c.id, c.defaultTransport]))
  );
  const [serverSecrets, setServerSecrets] = useState<Record<string, boolean>>({});
  const [dispatchReceipts, setDispatchReceipts] = useState<DispatchReceipt[]>([]);
  const [isDispatching, setIsDispatching] = useState(false);
  const [dispatchFeedback, setDispatchFeedback] = useState<string | null>(null);
  const [exportLogNotice, setExportLogNotice] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [activeCodeTab, setActiveCodeTab] = useState<'payload' | 'query' | 'pipeline'>('payload');

  useEffect(() => {
    let active = true;
    fetch('/api/siem/status')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!active || !data) return;
        if (Array.isArray(data.connectors)) {
          const map: Record<string, boolean> = {};
          data.connectors.forEach((c: { id: string; secretConfigured: boolean }) => {
            map[c.id] = Boolean(c.secretConfigured);
          });
          setServerSecrets(map);
        }
        if (Array.isArray(data.recentDispatches)) {
          setDispatchReceipts(data.recentDispatches);
        }
      })
      .catch(() => {
        // Non-blocking fallback
      });
    return () => {
      active = false;
    };
  }, []);

  const filteredConnectors = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return SIEM_CONNECTORS.filter((c) => {
      if (categoryFilter !== 'ALL' && c.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.vendor.toLowerCase().includes(q) ||
        c.formatLabel.toLowerCase().includes(q) ||
        c.queryLanguage.toLowerCase().includes(q) ||
        c.license.toLowerCase().includes(q)
      );
    });
  }, [categoryFilter, searchQuery]);

  const activeConnector = useMemo(
    () =>
      SIEM_CONNECTORS.find((c) => c.id === selectedId) ||
      filteredConnectors[0] ||
      SIEM_CONNECTORS[0],
    [selectedId, filteredConnectors]
  );

  const activeMinSeverity = minSeverityBySiem[activeConnector.id] || 'high';
  const activeTransport = transportBySiem[activeConnector.id] || activeConnector.defaultTransport;
  const isConnectorEnabled = Boolean(enabledConnectors[activeConnector.id]);

  const matchingEvents = useMemo(() => {
    const minRank =
      activeMinSeverity === 'critical'
        ? 4
        : activeMinSeverity === 'high'
          ? 3
          : activeMinSeverity === 'medium'
            ? 2
            : 1;
    const matched = telemetryEvents.filter((ev) => (SEVERITY_RANK[ev.severity] || 1) >= minRank);
    return matched.length > 0 ? matched : telemetryEvents.slice(0, 4);
  }, [telemetryEvents, activeMinSeverity]);

  const formattedPayload = useMemo(
    () => formatTelemetryForSiem(activeConnector, matchingEvents),
    [activeConnector, matchingEvents]
  );

  const enabledCount = useMemo(
    () => Object.values(enabledConnectors).filter(Boolean).length,
    [enabledConnectors]
  );
  const commercialEnabledCount = useMemo(
    () =>
      SIEM_CONNECTORS.filter((c) => c.category === 'commercial' && enabledConnectors[c.id]).length,
    [enabledConnectors]
  );
  const openSourceEnabledCount = useMemo(
    () =>
      SIEM_CONNECTORS.filter((c) => c.category === 'open_source' && enabledConnectors[c.id]).length,
    [enabledConnectors]
  );

  const handleCopy = (key: string, value: string) => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(value);
    }
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleDownloadNativePayload = () => {
    const mime =
      activeConnector.fileExtension === 'json'
        ? 'application/json;charset=utf-8'
        : 'text/plain;charset=utf-8';
    const blob = new Blob([formattedPayload], { type: mime });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `aegiscore_${activeConnector.id}_${activeConnector.format.toLowerCase()}_${new Date().toISOString().slice(0, 10)}.${activeConnector.fileExtension}`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  const handleExportAllEnabledManifest = () => {
    const manifest = {
      generated_at_utc: new Date().toISOString(),
      platform: 'AegisCore XDR Unified SIEM Router',
      fleet_sources: {
        firewalls: firewalls.length,
        edr_sensors: edrSensors.length,
        active_telemetry_events: telemetryEvents.length,
      },
      connectors: SIEM_CONNECTORS.map((c) => ({
        id: c.id,
        name: c.name,
        category: c.category,
        license: c.license,
        enabled: Boolean(enabledConnectors[c.id]),
        wire_format: c.format,
        transport: transportBySiem[c.id] || c.defaultTransport,
        min_severity: minSeverityBySiem[c.id] || 'high',
        endpoint_pattern: c.endpointPattern,
        server_secret_env: c.envVarName,
        secret_configured: Boolean(serverSecrets[c.id]),
      })),
    };
    const blob = new Blob([JSON.stringify(manifest, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `aegiscore_siem_connectors_manifest_${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  const escapeCefHeader = (val: string) =>
    val.replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/[\r\n]+/g, ' ').trim();

  const escapeCefExt = (val: string) =>
    val.replace(/\\/g, '\\\\').replace(/=/g, '\\=').replace(/[\r\n]+/g, ' ').trim();

  const severityToCefScore = (sev: TelemetryEvent['severity']): number => {
    switch (sev) {
      case 'critical':
        return 10;
      case 'high':
        return 8;
      case 'medium':
        return 5;
      case 'low':
        return 3;
      default:
        return 1;
    }
  };

  const handleExportStructuredJsonLogs = () => {
    const exportedAtUtc = new Date().toISOString();
    const eventsToExport = telemetryEvents.length > 0 ? telemetryEvents : matchingEvents;
    const payload = {
      schema_version: 'aegiscore.siem.ingestion.v2',
      exported_at_utc: exportedAtUtc,
      active_connector: {
        id: activeConnector.id,
        name: activeConnector.name,
        wire_format: activeConnector.format,
        transport: activeTransport,
      },
      fleet_summary: {
        firewalls: firewalls.length,
        edr_sensors: edrSensors.length,
        total_events: eventsToExport.length,
      },
      events: eventsToExport.map((ev) => ({
        event_id: ev.id,
        timestamp: ev.timestamp,
        exported_utc: exportedAtUtc,
        platform: ev.platform,
        device_host: ev.device,
        severity: ev.severity,
        severity_score: severityToCefScore(ev.severity),
        action: ev.action,
        protocol: ev.proto,
        source_ip: ev.srcIp,
        source_port: ev.srcPort,
        destination_ip: ev.dstIp,
        destination_port: ev.dstPort,
        anomaly_delta: ev.anomalyDelta ?? 0,
        mitre_tactic: ev.mitreTactic || null,
        mitre_technique: ev.mitreTechnique || null,
        message: ev.message,
      })),
    };

    const jsonText = JSON.stringify(payload, null, 2);
    const filename = `aegiscore_siem_logs_${exportedAtUtc.slice(0, 19).replace(/[:T]/g, '-')}.json`;
    const blob = new Blob([jsonText], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);

    setExportLogNotice(
      `Downloaded ${filename} (${eventsToExport.length} structured JSON events · ${(blob.size / 1024).toFixed(1)} KB)`
    );
  };

  const handleExportCefLogs = () => {
    const exportedAtUtc = new Date().toISOString();
    const epochMs = Date.now();
    const eventsToExport = telemetryEvents.length > 0 ? telemetryEvents : matchingEvents;

    const cefLines = eventsToExport.map((ev, idx) => {
      const sigId = escapeCefHeader(ev.id || `AEGIS-${idx + 1}`);
      const name = escapeCefHeader(`${ev.platform} ${ev.action} ${ev.proto}`);
      const sev = severityToCefScore(ev.severity);
      const extParts = [
        `rt=${epochMs - idx * 250}`,
        `dvchost=${escapeCefExt(ev.device)}`,
        `dvc=${escapeCefExt(ev.platform)}`,
        `act=${escapeCefExt(ev.action)}`,
        `proto=${escapeCefExt(ev.proto)}`,
        `src=${escapeCefExt(ev.srcIp)}`,
        `spt=${ev.srcPort}`,
        `dst=${escapeCefExt(ev.dstIp)}`,
        `dpt=${ev.dstPort}`,
        ev.mitreTactic ? `cs1=${escapeCefExt(ev.mitreTactic)} cs1Label=MitreTactic` : null,
        ev.mitreTechnique ? `cs2=${escapeCefExt(ev.mitreTechnique)} cs2Label=MitreTechnique` : null,
        `msg=${escapeCefExt(ev.message)}`,
      ].filter(Boolean);

      return `CEF:0|AegisCore|XDR-Command|4.2|${sigId}|${name}|${sev}|${extParts.join(' ')}`;
    });

    const cefText = cefLines.join('\n') + '\n';
    const filename = `aegiscore_siem_logs_${exportedAtUtc.slice(0, 19).replace(/[:T]/g, '-')}.cef`;
    const blob = new Blob([cefText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);

    setExportLogNotice(
      `Downloaded ${filename} (${eventsToExport.length} ArcSight CEF v0.1 records · ${(blob.size / 1024).toFixed(1)} KB)`
    );
  };

  const handleDispatchTestBatch = async () => {
    setIsDispatching(true);
    setDispatchFeedback(null);
    try {
      const res = await fetch('/api/siem/dispatch-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          siemId: activeConnector.id,
          format: activeConnector.format,
          transport: activeTransport,
          eventCount: matchingEvents.length,
          samplePayload: formattedPayload,
        }),
      });
      const data = (await res.json()) as { receipt?: DispatchReceipt; error?: string };
      if (!res.ok || !data.receipt) {
        setDispatchFeedback(data.error || 'Dispatch verification failed.');
        return;
      }
      setDispatchReceipts((prev) => [data.receipt!, ...prev].slice(0, 15));
      setDispatchFeedback(
        `Verified ${data.receipt.eventCount} events for ${data.receipt.siemName} (${data.receipt.dispatchId} · SHA-256 ${data.receipt.sha256Digest})`
      );
    } catch {
      setDispatchFeedback('Unable to contact server SIEM verification endpoint.');
    } finally {
      setIsDispatching(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-5 border-b border-slate-800">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span className="text-cyan-400 font-semibold">{t.siemForwarding.hubKicker}</span>
              <span aria-hidden="true">·</span>
              <span>6 Commercial &amp; 6 Open-Source / SOAR Connectors</span>
              <span aria-hidden="true">·</span>
              <span>TLS 1.3 mTLS · HEC · LEEF 2.0 · n8n · ECS · UDM</span>
            </div>
            <h1 className="text-xl sm:text-2xl font-bold text-slate-100 tracking-tight">
              {t.siemForwarding.hubTitle}
            </h1>
            <p className="text-sm text-slate-400 max-w-3xl leading-relaxed">
              {t.siemForwarding.hubSubtitle}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleExportStructuredJsonLogs}
              className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
              title="Download live normalized telemetry logs as structured JSON for SIEM ingestion"
            >
              <FileJson className="w-3.5 h-3.5 shrink-0" />
              <span>Export SIEM Logs (.json)</span>
            </button>
            <button
              type="button"
              onClick={handleExportCefLogs}
              className="px-3.5 py-2 rounded-lg bg-emerald-950/70 hover:bg-emerald-900/70 border border-emerald-700 text-emerald-200 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
              title="Download live telemetry logs in ArcSight Common Event Format (CEF v0.1) for SIEM collectors"
            >
              <Download className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span>Export CEF Logs (.cef)</span>
            </button>
            <button
              type="button"
              onClick={handleExportAllEnabledManifest}
              className="px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
            >
              <FileCode2 className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>Export Manifest</span>
            </button>
            {onNavigateTab && (
              <button
                type="button"
                onClick={() => onNavigateTab('threat_intel')}
                className="px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
              >
                <Radio className="w-3.5 h-3.5 shrink-0" />
                <span>Threat Intel IOCs</span>
              </button>
            )}
          </div>
        </div>

        {exportLogNotice && (
          <div className="rounded-lg bg-slate-950 border border-emerald-800/80 px-4 py-2.5 text-xs font-mono text-emerald-300 flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{exportLogNotice}</span>
            </span>
            <button
              type="button"
              onClick={() => setExportLogNotice(null)}
              className="text-slate-500 hover:text-slate-200 cursor-pointer"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* 4-Column Tabular KPI Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 font-mono tabular-nums">
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">Active SIEM Connectors</div>
            <div className="text-xl font-bold text-cyan-300 mt-1">
              {enabledCount} / {SIEM_CONNECTORS.length}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              {commercialEnabledCount} Commercial · {openSourceEnabledCount} Open Source
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">Live Telemetry Feed</div>
            <div className="text-xl font-bold text-slate-100 mt-1">
              {telemetryEvents.length} events
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              {firewalls.length} Firewalls · {edrSensors.length} EDR Sensors
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">Selected Wire Format</div>
            <div className="text-xl font-bold text-emerald-400 mt-1 truncate">
              {activeConnector.format}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5 truncate">
              {activeConnector.vendor}
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">Verified Dispatches</div>
            <div className="text-xl font-bold text-amber-300 mt-1">
              {dispatchReceipts.length}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              SHA-256 server-attested batches
            </div>
          </div>
        </div>
      </div>

      {/* Dedicated Enterprise Collector Cards: Splunk HEC & IBM QRadar LEEF/Syslog (TLS 1.3 + mTLS) */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6 items-stretch">
        <SplunkHecConfigCard
          telemetryEvents={telemetryEvents}
          secretConfigured={Boolean(serverSecrets.splunk)}
          onReceiptCreated={(receipt) =>
            setDispatchReceipts((prev) => [receipt, ...prev].slice(0, 15))
          }
        />
        <QRadarLeefConfigPanel
          telemetryEvents={telemetryEvents}
          secretConfigured={Boolean(serverSecrets.qradar)}
          onReceiptCreated={(receipt) =>
            setDispatchReceipts((prev) => [receipt, ...prev].slice(0, 15))
          }
        />
      </div>

      {/* n8n Real-Time SOAR & SIEM Fan-Out Orchestration Panel */}
      <N8nWorkflowAutomationPanel
        telemetryEvents={telemetryEvents}
        secretConfigured={Boolean(serverSecrets.n8n)}
        onReceiptCreated={(receipt) =>
          setDispatchReceipts((prev) => [receipt, ...prev].slice(0, 15))
        }
      />

      {/* Filter & Search Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 bg-slate-900 border border-slate-800 rounded-xl p-4">
        <div
          role="group"
          aria-label="Filter SIEM connectors by license model"
          className="inline-flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono"
        >
          {(
            [
              { id: 'ALL', label: `All SIEMs (${SIEM_CONNECTORS.length})` },
              {
                id: 'commercial',
                label: `Commercial (${SIEM_CONNECTORS.filter((c) => c.category === 'commercial').length})`,
              },
              {
                id: 'open_source',
                label: `Open Source (${SIEM_CONNECTORS.filter((c) => c.category === 'open_source').length})`,
              },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setCategoryFilter(tab.id)}
              className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                categoryFilter === tab.id
                  ? 'bg-cyan-400 text-slate-950 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative min-w-[260px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search Splunk, QRadar, LEEF, Wazuh, ECS, OpenSearch..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Master-Detail SIEM Directory & Live Wire Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Connector Directory */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between text-xs font-mono text-slate-400">
            <span>SIEM Connector Catalog</span>
            <span className="tabular-nums">{filteredConnectors.length} shown</span>
          </div>
          <div className="divide-y divide-slate-800/80 max-h-[680px] overflow-y-auto">
            {filteredConnectors.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-400 space-y-2">
                <p>No SIEM connectors match your search filter.</p>
                <button
                  type="button"
                  onClick={() => {
                    setCategoryFilter('ALL');
                    setSearchQuery('');
                  }}
                  className="text-cyan-400 hover:text-cyan-300 underline cursor-pointer"
                >
                  Reset Filters
                </button>
              </div>
            ) : (
              filteredConnectors.map((conn) => {
                const isSelected = conn.id === activeConnector.id;
                const isEnabled = Boolean(enabledConnectors[conn.id]);
                const hasSecret = Boolean(serverSecrets[conn.id]);
                return (
                  <div
                    key={conn.id}
                    onClick={() => setSelectedId(conn.id)}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setSelectedId(conn.id);
                      }
                    }}
                    className={`p-4 transition-colors cursor-pointer ${
                      isSelected
                        ? 'bg-slate-800/70'
                        : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0 space-y-1">
                        <div className="flex items-center gap-2 text-xs font-mono text-slate-400">
                          <span
                            className={
                              conn.category === 'commercial'
                                ? 'text-amber-300 font-semibold'
                                : 'text-emerald-400 font-semibold'
                            }
                          >
                            {conn.category === 'commercial' ? 'Commercial' : 'Open Source'}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="truncate">{conn.formatLabel}</span>
                        </div>
                        <div className="text-sm font-semibold text-slate-100 truncate">
                          {conn.name}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 flex flex-wrap items-center gap-x-2">
                          <span>{conn.license}</span>
                          <span aria-hidden="true">·</span>
                          <span className={hasSecret ? 'text-emerald-400' : 'text-slate-500'}>
                            {hasSecret ? 'Server Secret Active' : 'Schema Mode'}
                          </span>
                        </div>
                      </div>

                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setEnabledConnectors((prev) => ({
                            ...prev,
                            [conn.id]: !prev[conn.id],
                          }));
                        }}
                        aria-pressed={isEnabled}
                        className={`px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold border whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                          isEnabled
                            ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                            : 'bg-slate-950 border-slate-700 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {isEnabled ? 'Forwarding On' : 'Paused'}
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Right: Active Connector Inspector, Wire Formatter & Query Workbench */}
        <div className="lg:col-span-7 space-y-5">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 pb-4 border-b border-slate-800">
              <div className="space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                  <span
                    className={
                      activeConnector.category === 'commercial'
                        ? 'text-amber-300 font-semibold'
                        : 'text-emerald-400 font-semibold'
                    }
                  >
                    {activeConnector.category === 'commercial' ? 'Commercial SIEM' : 'Open-Source SIEM'}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{activeConnector.vendor}</span>
                  <span aria-hidden="true">·</span>
                  <span>{activeConnector.queryLanguage}</span>
                </div>
                <h2 className="text-lg font-bold text-slate-100">{activeConnector.name}</h2>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {activeConnector.description}
                </p>
              </div>

              <button
                type="button"
                onClick={() => void handleDispatchTestBatch()}
                disabled={isDispatching}
                className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50 transition-colors cursor-pointer"
              >
                <Send className="w-3.5 h-3.5 shrink-0" />
                <span>
                  {isDispatching
                    ? 'Verifying Batch...'
                    : `Dispatch Test (${matchingEvents.length} Events)`}
                </span>
              </button>
            </div>

            {dispatchFeedback && (
              <div
                role="status"
                className="rounded-lg bg-slate-950 border border-emerald-800/80 px-3.5 py-2.5 text-xs font-mono text-emerald-300 flex items-center justify-between gap-2"
              >
                <span className="inline-flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>{dispatchFeedback}</span>
                </span>
                <button
                  type="button"
                  onClick={() => setDispatchFeedback(null)}
                  className="text-slate-400 hover:text-slate-200 whitespace-nowrap cursor-pointer"
                >
                  Dismiss
                </button>
              </div>
            )}

            {/* Forwarding Policy Controls */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono">
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5">
                <label
                  htmlFor="siem-min-severity"
                  className="text-slate-400 flex items-center gap-1.5"
                >
                  <Filter className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Min Severity</span>
                </label>
                <select
                  id="siem-min-severity"
                  value={activeMinSeverity}
                  onChange={(e) =>
                    setMinSeverityBySiem((prev) => ({
                      ...prev,
                      [activeConnector.id]: e.target.value as MinSeverity,
                    }))
                  }
                  className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1.5 text-slate-100 focus:outline-none focus:border-cyan-500 cursor-pointer"
                >
                  <option value="critical">Critical Only</option>
                  <option value="high">High &amp; Critical</option>
                  <option value="medium">Medium &amp; Above</option>
                  <option value="all">All Telemetry</option>
                </select>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5">
                <label
                  htmlFor="siem-transport"
                  className="text-slate-400 flex items-center gap-1.5"
                >
                  <Lock className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Transport Protocol</span>
                </label>
                <select
                  id="siem-transport"
                  value={activeTransport}
                  onChange={(e) =>
                    setTransportBySiem((prev) => ({
                      ...prev,
                      [activeConnector.id]: e.target.value,
                    }))
                  }
                  className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1.5 text-slate-100 focus:outline-none focus:border-cyan-500 cursor-pointer"
                >
                  <option value="HTTPS / TLS 1.3">HTTPS / TLS 1.3</option>
                  <option value="Syslog RFC 5425 (mTLS 6514)">Syslog RFC 5425 (mTLS 6514)</option>
                  <option value="OTLP / gRPC TLS">OTLP / gRPC TLS</option>
                </select>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5">
                <div className="text-slate-400 flex items-center gap-1.5">
                  <Shield className="w-3.5 h-3.5 text-amber-400" />
                  <span>Server Secret Binding</span>
                </div>
                <div className="text-slate-200 truncate font-semibold pt-1">
                  {activeConnector.envVarName}
                </div>
                <div className="text-[11px] text-slate-500">
                  {serverSecrets[activeConnector.id]
                    ? 'Configured in server env'
                    : isConnectorEnabled
                      ? 'Set in Settings → Secrets for live push'
                      : 'Connector currently paused'}
                </div>
              </div>
            </div>

            {/* Endpoint Pattern */}
            <div className="rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
              <div className="text-slate-400 truncate">
                Target Endpoint:{' '}
                <span className="text-cyan-300">{activeConnector.endpointPattern}</span>
              </div>
              <button
                type="button"
                onClick={handleDownloadNativePayload}
                className="text-emerald-300 hover:text-emerald-200 inline-flex items-center gap-1.5 font-semibold whitespace-nowrap cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Download .{activeConnector.fileExtension}</span>
              </button>
            </div>

            {/* Code / Payload / Query Tabs */}
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div
                  role="tablist"
                  className="inline-flex items-center gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeCodeTab === 'payload'}
                    onClick={() => setActiveCodeTab('payload')}
                    className={`px-3 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                      activeCodeTab === 'payload'
                        ? 'bg-slate-800 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    Live {activeConnector.formatLabel}
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeCodeTab === 'query'}
                    onClick={() => setActiveCodeTab('query')}
                    className={`px-3 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                      activeCodeTab === 'query'
                        ? 'bg-slate-800 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    Hunting Query / Rule
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeCodeTab === 'pipeline'}
                    onClick={() => setActiveCodeTab('pipeline')}
                    className={`px-3 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                      activeCodeTab === 'pipeline'
                        ? 'bg-slate-800 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    Collector Config
                  </button>
                </div>

                <button
                  type="button"
                  onClick={() =>
                    handleCopy(
                      `${activeConnector.id}-${activeCodeTab}`,
                      activeCodeTab === 'payload'
                        ? formattedPayload
                        : activeCodeTab === 'query'
                          ? activeConnector.huntingQuery
                          : activeConnector.pipelineConfig
                    )
                  }
                  className="px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 text-xs font-mono inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                >
                  {copiedKey === `${activeConnector.id}-${activeCodeTab}` ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      <span className="text-emerald-300">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5 text-cyan-400" />
                      <span>Copy Snippet</span>
                    </>
                  )}
                </button>
              </div>

              <pre className="rounded-lg bg-slate-950 border border-slate-800 p-4 text-[11px] font-mono text-slate-200 overflow-x-auto max-h-72 leading-relaxed">
                {activeCodeTab === 'payload'
                  ? formattedPayload
                  : activeCodeTab === 'query'
                    ? activeConnector.huntingQuery
                    : activeConnector.pipelineConfig}
              </pre>
            </div>
          </div>

          {/* Server-Verified SIEM Dispatch Audit Log */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-800">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <Database className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>SIEM Forwarding Verification Ledger</span>
              </div>
              <span className="text-xs font-mono text-slate-400 tabular-nums">
                {dispatchReceipts.length} recorded
              </span>
            </div>

            {dispatchReceipts.length === 0 ? (
              <div className="text-xs text-slate-400 py-3">
                Select any commercial or open-source SIEM above and click <strong className="text-slate-200">Dispatch Test</strong> to verify wire formatting and generate a SHA-256 forwarding receipt.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono tabular-nums">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-3 font-medium">Dispatch ID</th>
                      <th className="py-2 pr-3 font-medium">Target SIEM</th>
                      <th className="py-2 pr-3 font-medium">Format</th>
                      <th className="py-2 pr-3 font-medium text-right">Events</th>
                      <th className="py-2 font-medium">SHA-256 Receipt</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 text-slate-300">
                    {dispatchReceipts.slice(0, 8).map((rec) => (
                      <tr key={rec.dispatchId}>
                        <td className="py-2 pr-3 text-cyan-300 whitespace-nowrap">{rec.dispatchId}</td>
                        <td className="py-2 pr-3 text-slate-100 whitespace-nowrap">{rec.siemName}</td>
                        <td className="py-2 pr-3 text-slate-400 whitespace-nowrap">{rec.format}</td>
                        <td className="py-2 pr-3 text-right text-emerald-400">{rec.eventCount}</td>
                        <td className="py-2 text-slate-400 whitespace-nowrap">{rec.sha256Digest}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Open-Source & Commercial Observability & Telemetry Hub (Grafana, Prometheus, Loki, OTel, Datadog, Dynatrace, New Relic, etc.) */}
      <ObservabilityTelemetryIntegrationsHub telemetryEvents={telemetryEvents} />

      {/* Enterprise Architecture: IBM Tivoli Netcool, CISO Assistant, RCDevs & PAM/IAM Matrix */}
      <EnterpriseStackAndIamPamMatrix />

      {/* ANSSI Visa, NIS2 & LPM Approved Software Integrations Hub */}
      <AnssiNis2LpmSoftwareHub />
    </div>
  );
};
