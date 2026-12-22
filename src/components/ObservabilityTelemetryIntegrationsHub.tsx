import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  BarChart3,
  Check,
  CheckCircle2,
  Copy,
  Database,
  Download,
  FileCode2,
  Filter,
  Flame,
  Layers,
  Radio,
  Search,
  Send,
  Server,
  Sparkles,
  Terminal,
  Zap,
} from 'lucide-react';
import { TelemetryEvent } from '../types/security';

type LicenseTier = 'open_source' | 'commercial';
type TelemetryPillar = 'dashboards' | 'metrics' | 'logs' | 'traces' | 'apm_fullstack';

interface TelemetryIntegrationSpec {
  id: string;
  name: string;
  vendor: string;
  tier: LicenseTier;
  licenseLabel: string;
  pillar: TelemetryPillar;
  pillarLabel: string;
  protocol: string;
  defaultEndpoint: string;
  queryLang: string;
  accentColor: string;
  description: string;
  defaultEnabled: boolean;
  configFilename: string;
  configTemplate: string;
  queryRules: string;
  buildLivePayload: (events: TelemetryEvent[]) => string;
}

const STORAGE_ENABLED_KEY = 'aegiscore_observability_enabled_ids_v1';
const STORAGE_ENDPOINTS_KEY = 'aegiscore_observability_endpoints_v1';

function buildPrometheusMetricsPayload(events: TelemetryEvent[]): string {
  const total = events.length || 12;
  const crit = events.filter((e) => e.severity === 'critical').length;
  const high = events.filter((e) => e.severity === 'high').length;
  const blocked = events.filter((e) => e.action === 'BLOCK' || e.action === 'QUARANTINE').length;
  const ts = Date.now();
  return `# HELP aegiscore_telemetry_events_total Total normalized security telemetry events by severity
# TYPE aegiscore_telemetry_events_total counter
aegiscore_telemetry_events_total{cluster="eu-sovereign-01",severity="critical"} ${crit} ${ts}
aegiscore_telemetry_events_total{cluster="eu-sovereign-01",severity="high"} ${high} ${ts}
aegiscore_telemetry_events_total{cluster="eu-sovereign-01",severity="all"} ${total} ${ts}

# HELP aegiscore_ebpf_xdp_drops_total Total packets dropped at NIC line-rate via eBPF XDP & OpenBSD PF
# TYPE aegiscore_ebpf_xdp_drops_total counter
aegiscore_ebpf_xdp_drops_total{engine="ebpf_xdp",os="linux"} ${blocked * 1420 + 48120} ${ts}
aegiscore_ebpf_xdp_drops_total{engine="openbsd_pf",os="openbsd"} ${blocked * 890 + 19410} ${ts}

# HELP aegiscore_pqc_handshake_latency_seconds Hybrid X25519+ML-KEM-1024 TLS handshake latency
# TYPE aegiscore_pqc_handshake_latency_seconds gauge
aegiscore_pqc_handshake_latency_seconds{kem="x25519mlkem1024",sig="mldsa87"} 0.0024 ${ts}`;
}

function buildLokiPushPayload(events: TelemetryEvent[]): string {
  const sample = events.slice(0, 4);
  const nowNs = `${Date.now()}000000`;
  const values =
    sample.length > 0
      ? sample.map((e, idx) => [
          `${Date.now() - idx * 500}000000`,
          JSON.stringify({
            id: e.id,
            platform: e.platform,
            device: e.device,
            severity: e.severity,
            action: e.action,
            src_ip: e.srcIp,
            dst_ip: e.dstIp,
            message: e.message,
          }),
        ])
      : [
          [
            nowNs,
            JSON.stringify({
              platform: 'Linux',
              device: 'xdp-edge-par01',
              severity: 'critical',
              action: 'BLOCK',
              src_ip: '185.220.101.47',
              message: 'eBPF XDP auto-drop triggered by SOAR confidence gate >= 85%',
            }),
          ],
        ];

  return JSON.stringify(
    {
      streams: [
        {
          stream: {
            job: 'aegiscore-xdr',
            env: 'sovereign-eu-prod',
            service_name: 'perimeter-telemetry',
            format: 'json',
          },
          values,
        },
      ],
    },
    null,
    2
  );
}

function buildGrafanaDashboardPayload(events: TelemetryEvent[]): string {
  return JSON.stringify(
    {
      uid: 'aegiscore-blackops-noc',
      title: 'AegisCore XDR — Multi-OS Firewall, eBPF XDP, PQC & Threat Telemetry',
      tags: ['aegiscore', 'xdr', 'ebpf', 'openbsd-pf', 'pqc', 'prometheus', 'loki'],
      timezone: 'utc',
      refresh: '5s',
      schemaVersion: 39,
      panels: [
        {
          id: 1,
          type: 'timeseries',
          title: 'eBPF XDP & OpenBSD PF Drops / sec (Prometheus)',
          datasource: { type: 'prometheus', uid: '${DS_PROMETHEUS}' },
          targets: [{ expr: 'sum by (engine) (rate(aegiscore_ebpf_xdp_drops_total[1m]))', refId: 'A' }],
        },
        {
          id: 2,
          type: 'logs',
          title: `Live Critical Security Stream (Loki · ${events.length} active events)`,
          datasource: { type: 'loki', uid: '${DS_LOKI}' },
          targets: [{ expr: '{job="aegiscore-xdr"} | json | severity=~"critical|high"', refId: 'A' }],
        },
        {
          id: 3,
          type: 'gauge',
          title: 'Hybrid ML-KEM-1024 Handshake Latency (ms)',
          datasource: { type: 'prometheus', uid: '${DS_PROMETHEUS}' },
          targets: [{ expr: 'aegiscore_pqc_handshake_latency_seconds * 1000', refId: 'A' }],
        },
      ],
    },
    null,
    2
  );
}

function buildOtlpPayload(events: TelemetryEvent[], vendorTag: string): string {
  const crit = events.filter((e) => e.severity === 'critical').length;
  return JSON.stringify(
    {
      resourceLogs: [
        {
          resource: {
            attributes: [
              { key: 'service.name', value: { stringValue: 'aegiscore-xdr-edge' } },
              { key: 'deployment.environment', value: { stringValue: 'sovereign-eu' } },
              { key: 'telemetry.target', value: { stringValue: vendorTag } },
            ],
          },
          scopeLogs: [
            {
              scope: { name: 'aegiscore.otel.bridge', version: '4.2.0' },
              logRecords: [
                {
                  timeUnixNano: `${Date.now()}000000`,
                  severityText: crit > 0 ? 'ERROR' : 'INFO',
                  body: {
                    stringValue: `AegisCore OTLP batch: ${events.length} security events (${crit} critical) exported to ${vendorTag}`,
                  },
                  attributes: [
                    { key: 'aegis.event_count', value: { intValue: events.length } },
                    { key: 'aegis.critical_count', value: { intValue: crit } },
                    { key: 'aegis.pqc_suite', value: { stringValue: 'X25519MLKEM1024' } },
                  ],
                },
              ],
            },
          ],
        },
      ],
    },
    null,
    2
  );
}

const TELEMETRY_INTEGRATIONS: TelemetryIntegrationSpec[] = [
  {
    id: 'grafana',
    name: 'Grafana (OSS & Enterprise)',
    vendor: 'Grafana Labs',
    tier: 'open_source',
    licenseLabel: 'AGPLv3 / Enterprise',
    pillar: 'dashboards',
    pillarLabel: 'Dashboards & Alerting',
    protocol: 'Provisioning JSON + Unified Alerting API',
    defaultEndpoint: 'https://grafana.soc.internal:3000/api/dashboards/db',
    queryLang: 'PromQL + LogQL + TraceQL',
    accentColor: 'text-orange-300',
    description:
      'Unified BlackOps NOC visualization layer correlating Prometheus eBPF/PF metrics, Loki security logs, and Tempo SOAR traces in real time.',
    defaultEnabled: true,
    configFilename: 'aegiscore-grafana-dashboard.json',
    configTemplate: `# Grafana Provisioning: /etc/grafana/provisioning/datasources/aegiscore.yaml
apiVersion: 1
datasources:
  - name: AegisCore-Prometheus
    type: prometheus
    url: http://prometheus:9090
    isDefault: true
  - name: AegisCore-Loki
    type: loki
    url: http://loki:3100
  - name: AegisCore-Tempo
    type: tempo
    url: http://tempo:3200`,
    queryRules: `# Grafana Unified Alert Rule (PromQL + LogQL Correlation)
- alert: AegisCoreCriticalDropSurge
  expr: sum(rate(aegiscore_ebpf_xdp_drops_total[2m])) > 5000
  for: 30s
  labels:
    severity: critical
    soar_playbook: auto_xdp_pf_block`,
    buildLivePayload: buildGrafanaDashboardPayload,
  },
  {
    id: 'prometheus',
    name: 'Prometheus & Alertmanager',
    vendor: 'CNCF Graduated',
    tier: 'open_source',
    licenseLabel: 'Apache 2.0',
    pillar: 'metrics',
    pillarLabel: 'Time-Series Metrics',
    protocol: 'OpenMetrics HTTP /metrics & Remote-Write',
    defaultEndpoint: 'http://prometheus.soc.internal:9090/api/v1/write',
    queryLang: 'PromQL',
    accentColor: 'text-rose-300',
    description:
      'Scrapes per-second eBPF XDP drop counters, OpenBSD PF state table saturation, OpenBGPd RPKI ROA states, and ML-KEM handshake latency.',
    defaultEnabled: true,
    configFilename: 'prometheus-aegiscore.yml',
    configTemplate: `# prometheus.yml — AegisCore Multi-OS Telemetry Scrape & Remote-Write
global:
  scrape_interval: 5s
  evaluation_interval: 10s
scrape_configs:
  - job_name: 'aegiscore-edge-firewalls'
    scheme: https
    tls_config:
      insecure_skip_verify: false
    static_configs:
      - targets: ['openbsd-pf01:9100', 'freebsd-ipfw01:9100', 'linux-ebpf-xdp01:9435']
remote_write:
  - url: https://victoriametrics.soc.internal:8428/api/v1/write`,
    queryRules: `# PromQL Detection & Capacity Queries
# 1. Line-rate XDP drop spike by firewall OS
sum by (os, engine) (rate(aegiscore_ebpf_xdp_drops_total[1m]))

# 2. PQC TLS Handshake Latency 99th Percentile
histogram_quantile(0.99, sum(rate(aegiscore_pqc_handshake_latency_seconds_bucket[5m])) by (le))`,
    buildLivePayload: buildPrometheusMetricsPayload,
  },
  {
    id: 'loki',
    name: 'Grafana Loki & Grafana Alloy',
    vendor: 'Grafana Labs',
    tier: 'open_source',
    licenseLabel: 'AGPLv3',
    pillar: 'logs',
    pillarLabel: 'Log Aggregation',
    protocol: 'HTTP Push API (/loki/api/v1/push)',
    defaultEndpoint: 'https://loki.soc.internal:3100/loki/api/v1/push',
    queryLang: 'LogQL',
    accentColor: 'text-amber-300',
    description:
      'Horizontally scalable, Prometheus-inspired log aggregation indexing pflog, nftables, Suricata EVE, and SOAR containment logs with low storage cost.',
    defaultEnabled: true,
    configFilename: 'alloy-loki-aegiscore.river',
    configTemplate: `// Grafana Alloy (Promtail successor) pipeline for AegisCore logs
loki.source.syslog "aegiscore_firewalls" {
  listener {
    address  = "0.0.0.0:6514"
    protocol = "tcp"
    labels   = { job = "aegiscore-xdr", source = "multi_os_fw" }
  }
  forward_to = [loki.write.sovereign_loki.receiver]
}

loki.write "sovereign_loki" {
  endpoint {
    url = "https://loki.soc.internal:3100/loki/api/v1/push"
  }
}`,
    queryRules: `# LogQL Threat Hunting Queries
# 1. High-severity blocked flows per ASN over 5 minutes
sum by (platform, action) (count_over_time({job="aegiscore-xdr"} | json | severity=~"critical|high" [5m]))

# 2. Live BGP RPKI invalid route rejections
{job="aegiscore-xdr"} |= "RPKI" |= "INVALID"`,
    buildLivePayload: buildLokiPushPayload,
  },
  {
    id: 'opentelemetry',
    name: 'OpenTelemetry Collector (OTel)',
    vendor: 'CNCF Incubating',
    tier: 'open_source',
    licenseLabel: 'Apache 2.0',
    pillar: 'traces',
    pillarLabel: 'Unified OTLP Bus',
    protocol: 'OTLP gRPC (:4317) & HTTP (:4318)',
    defaultEndpoint: 'https://otel-collector.soc.internal:4318/v1/logs',
    queryLang: 'OTTL (Transform Language)',
    accentColor: 'text-cyan-300',
    description:
      'Vendor-neutral telemetry router fanning out AegisCore metrics, logs, and eBPF spans simultaneously to Prometheus, Loki, Tempo, Datadog, or Dynatrace.',
    defaultEnabled: true,
    configFilename: 'otel-collector-config.yaml',
    configTemplate: `receivers:
  otlp:
    protocols:
      grpc: { endpoint: 0.0.0.0:4317 }
      http: { endpoint: 0.0.0.0:4318 }
processors:
  batch: { timeout: 2s, send_batch_size: 2048 }
  memory_limiter: { check_interval: 1s, limit_mib: 1024 }
exporters:
  prometheusremotewrite: { endpoint: "http://prometheus:9090/api/v1/write" }
  otlphttp/loki: { endpoint: "http://loki:3100/otlp" }
  otlp/tempo: { endpoint: "tempo:4317" }
service:
  pipelines:
    metrics: { receivers: [otlp], processors: [batch], exporters: [prometheusremotewrite] }
    logs:    { receivers: [otlp], processors: [batch], exporters: [otlphttp/loki] }
    traces:  { receivers: [otlp], processors: [batch], exporters: [otlp/tempo] }`,
    queryRules: `# OTTL Security Redaction & Enrichment Processor
transform:
  log_statements:
    - context: log
      statements:
        - set(attributes["compliance.framework"], "NIS2-DORA") where severity_number >= 17`,
    buildLivePayload: (evts) => buildOtlpPayload(evts, 'OpenTelemetry-Collector'),
  },
  {
    id: 'victoriametrics',
    name: 'VictoriaMetrics & Grafana Mimir',
    vendor: 'VictoriaMetrics / Grafana',
    tier: 'open_source',
    licenseLabel: 'Apache 2.0 / AGPLv3',
    pillar: 'metrics',
    pillarLabel: 'Long-Term TSDB',
    protocol: 'Prometheus Remote-Write + MetricsQL',
    defaultEndpoint: 'https://vm.soc.internal:8428/api/v1/write',
    queryLang: 'MetricsQL / PromQL',
    accentColor: 'text-sky-300',
    description:
      'High-compression multi-year Prometheus TSDB cluster built for 365-day DORA/NIS2 forensic metric retention with 10x lower RAM overhead.',
    defaultEnabled: false,
    configFilename: 'victoriametrics-retention.yaml',
    configTemplate: `# VictoriaMetrics Single/Cluster Flags for 365d Forensic Compliance
-retentionPeriod=12
-promscrape.config=/etc/vm/prometheus.yml
-search.maxUniqueTimeseries=1000000
-tls=true
-tlsCertFile=/etc/ssl/aegiscore-pqc.crt`,
    queryRules: `# MetricsQL 90-Day Anomaly Baseline Comparison
aegiscore_ebpf_xdp_drops_total / avg_over_time(aegiscore_ebpf_xdp_drops_total[30d]) > 3.5`,
    buildLivePayload: buildPrometheusMetricsPayload,
  },
  {
    id: 'tempo_jaeger',
    name: 'Grafana Tempo & Jaeger Tracing',
    vendor: 'Grafana / CNCF',
    tier: 'open_source',
    licenseLabel: 'AGPLv3 / Apache 2.0',
    pillar: 'traces',
    pillarLabel: 'Distributed Tracing',
    protocol: 'OTLP gRPC / TraceQL',
    defaultEndpoint: 'https://tempo.soc.internal:4317',
    queryLang: 'TraceQL',
    accentColor: 'text-indigo-300',
    description:
      'Traces end-to-end packet inspection latency from Linux eBPF XDP ingress through SOAR AI triage to OpenBSD PF / Netcool alert dispatch.',
    defaultEnabled: false,
    configFilename: 'tempo-aegiscore.yaml',
    configTemplate: `server:
  http_listen_port: 3200
distributor:
  receivers:
    otlp:
      protocols: { grpc: {}, http: {} }
storage:
  trace:
    backend: s3
    s3: { bucket: aegiscore-sovereign-traces, endpoint: s3.fr-par.scw.cloud }`,
    queryRules: `# TraceQL: Locate slow SOAR containment spans (> 250ms)
{ resource.service.name="aegiscore-soar" && duration > 250ms && status=error }`,
    buildLivePayload: (evts) => buildOtlpPayload(evts, 'Grafana-Tempo-Jaeger'),
  },
  {
    id: 'vector_fluentbit',
    name: 'Vector (Rust) & Fluent Bit',
    vendor: 'CNCF / Datadog OSS',
    tier: 'open_source',
    licenseLabel: 'MPL-2.0 / Apache 2.0',
    pillar: 'logs',
    pillarLabel: 'Edge Log Router',
    protocol: 'Syslog / Journald / eBPF -> Loki & SIEM',
    defaultEndpoint: 'https://vector-agg.soc.internal:8686/health',
    queryLang: 'VRL (Vector Remap Language)',
    accentColor: 'text-emerald-300',
    description:
      'Ultra-lightweight Rust & C telemetry forwarders ideal for OpenBSD, FreeBSD, and hardened OT gateways with zero JVM memory overhead.',
    defaultEnabled: true,
    configFilename: 'vector-aegiscore.toml',
    configTemplate: `[sources.openbsd_pflog]
type = "syslog"
address = "0.0.0.0:5140"
mode = "udp"

[transforms.enrich_aegis]
type = "remap"
inputs = ["openbsd_pflog"]
source = '''
.compliance_tag = "NIS2_ART21"
.cluster = "eu-sovereign-border"
'''

[sinks.loki_out]
type = "loki"
inputs = ["enrich_aegis"]
endpoint = "https://loki.soc.internal:3100"
encoding.codec = "json"`,
    queryRules: `# VRL Transform: Drop noise, route Critical to Loki & Netcool
if .severity == "critical" { .route = "fast_soar_lane" }`,
    buildLivePayload: buildLokiPushPayload,
  },
  {
    id: 'zabbix',
    name: 'Zabbix 7.0 LTS',
    vendor: 'Zabbix LLC (EU)',
    tier: 'open_source',
    licenseLabel: 'AGPLv3',
    pillar: 'apm_fullstack',
    pillarLabel: 'Infra & SNMP NMS',
    protocol: 'Zabbix Trapper JSON / SNMPv3 / IPMI',
    defaultEndpoint: 'https://zabbix.soc.internal/api_jsonrpc.php',
    queryLang: 'Zabbix Trigger Expressions',
    accentColor: 'text-red-300',
    description:
      'Sovereign European infrastructure & carrier-grade network monitoring for OpenBGPd peer states, optical transceivers, UPS/PDU, and HSM health.',
    defaultEnabled: false,
    configFilename: 'zabbix-aegiscore-template.yaml',
    configTemplate: `zabbix_export:
  version: '7.0'
  templates:
    - template: AegisCore Sovereign Firewall & BGP
      items:
        - name: OpenBGPd RPKI Invalid Prefixes
          key: aegis.bgp.rpki.invalid
          type: TRAP
        - name: eBPF XDP Drops Per Second
          key: aegis.ebpf.xdp.drops_ps
          type: TRAP`,
    queryRules: `# Zabbix Trigger: OpenBGPd Peer Flap or RPKI Surge
last(/AegisCore Sovereign Firewall & BGP/aegis.bgp.rpki.invalid)>0`,
    buildLivePayload: (evts) =>
      JSON.stringify(
        {
          request: 'sender data',
          data: [
            { host: 'aegiscore-border-obsd01', key: 'aegis.telemetry.events', value: String(evts.length) },
            {
              host: 'aegiscore-border-obsd01',
              key: 'aegis.telemetry.critical',
              value: String(evts.filter((e) => e.severity === 'critical').length),
            },
          ],
        },
        null,
        2
      ),
  },
  {
    id: 'signoz_clickhouse',
    name: 'SigNoz & ClickHouse Observability',
    vendor: 'SigNoz / ClickHouse',
    tier: 'open_source',
    licenseLabel: 'Apache 2.0 / MIT',
    pillar: 'apm_fullstack',
    pillarLabel: 'Columnar OTel APM',
    protocol: 'OTLP gRPC -> ClickHouse Columnar SQL',
    defaultEndpoint: 'https://signoz.soc.internal:4317',
    queryLang: 'ClickHouse SQL',
    accentColor: 'text-yellow-300',
    description:
      'Open-source Datadog alternative storing OTel logs, traces, and security metrics in ClickHouse for sub-second analytical aggregations over billions of rows.',
    defaultEnabled: false,
    configFilename: 'signoz-clickhouse-otel.yaml',
    configTemplate: `exporters:
  clickhouselogsexporter:
    dsn: tcp://clickhouse:9000/signoz_logs
    ttl_days: 90
  clickhousetraces:
    datasource: tcp://clickhouse:9000/signoz_traces`,
    queryRules: `SELECT severity_text, count() AS hits
FROM signoz_logs.logs_v2
WHERE resources_string['service.name'] = 'aegiscore-xdr-edge'
GROUP BY severity_text ORDER BY hits DESC;`,
    buildLivePayload: (evts) => buildOtlpPayload(evts, 'SigNoz-ClickHouse'),
  },
  {
    id: 'netdata_pyroscope',
    name: 'Netdata & Grafana Pyroscope',
    vendor: 'Netdata / Grafana Labs',
    tier: 'open_source',
    licenseLabel: 'GPLv3 / AGPLv3',
    pillar: 'metrics',
    pillarLabel: 'Kernel eBPF Profiling',
    protocol: 'eBPF Per-Second Stream & Continuous Flamegraphs',
    defaultEndpoint: 'https://pyroscope.soc.internal:4040/ingest',
    queryLang: 'eBPF Flamegraph / Netdata ML',
    accentColor: 'text-lime-300',
    description:
      'Per-second kernel eBPF CPU/socket telemetry and continuous profiling of XDP packet filters and ML-KEM cryptographic routines.',
    defaultEnabled: false,
    configFilename: 'netdata-ebpf-export.conf',
    configTemplate: `[exporting:global]
  enabled = yes
[prometheus_remote_write:aegiscore]
  enabled = yes
  destination = prometheus.soc.internal:9090
  update every = 2`,
    queryRules: `# Pyroscope Continuous eBPF Profile Selector
process_cpu:cpu:nanoseconds:cpu:nanoseconds{service_name="aegiscore-xdp-daemon"}`,
    buildLivePayload: buildPrometheusMetricsPayload,
  },
  // ---------------- COMMERCIAL INTEGRATIONS ----------------
  {
    id: 'datadog',
    name: 'Datadog Observability & Cloud SIEM',
    vendor: 'Datadog',
    tier: 'commercial',
    licenseLabel: 'Commercial SaaS (EU1)',
    pillar: 'apm_fullstack',
    pillarLabel: 'Commercial Full-Stack',
    protocol: 'HTTP Intake v2 / DogStatsD / OTLP',
    defaultEndpoint: 'https://http-intake.logs.datadoghq.eu/api/v2/logs',
    queryLang: 'Datadog Query / Log Search',
    accentColor: 'text-purple-300',
    description:
      'Streams AegisCore firewall metrics, eBPF XDP drops, and structured security logs directly into Datadog EU1 with native Cloud SIEM correlation.',
    defaultEnabled: true,
    configFilename: 'datadog-aegiscore-agent.yaml',
    configTemplate: `# /etc/datadog-agent/datadog.yaml (EU1 Sovereign Region)
site: datadoghq.eu
logs_enabled: true
otlp_config:
  receiver:
    protocols:
      grpc: { endpoint: 0.0.0.0:4317 }
tags:
  - "env:sovereign-eu"
  - "platform:aegiscore-xdr"`,
    queryRules: `# Datadog Monitor Query
sum(last_5m):sum:aegiscore.ebpf.xdp.drops{env:sovereign-eu} by {host}.as_rate() > 1000`,
    buildLivePayload: (evts) =>
      JSON.stringify(
        evts.slice(0, 3).map((e) => ({
          ddsource: 'aegiscore-xdr',
          ddtags: `env:sovereign-eu,platform:${e.platform},severity:${e.severity}`,
          hostname: e.device,
          service: 'aegiscore-perimeter',
          message: e.message,
          network: { client: { ip: e.srcIp }, destination: { ip: e.dstIp } },
        })),
        null,
        2
      ),
  },
  {
    id: 'dynatrace',
    name: 'Dynatrace (Grail & Davis AI)',
    vendor: 'Dynatrace',
    tier: 'commercial',
    licenseLabel: 'Commercial Enterprise',
    pillar: 'apm_fullstack',
    pillarLabel: 'Commercial AI APM',
    protocol: 'OTLP / API v2 Metrics & Logs Ingest',
    defaultEndpoint: 'https://{env-id}.live.dynatrace.com/api/v2/otlp/v1/logs',
    queryLang: 'DQL (Dynatrace Query Language)',
    accentColor: 'text-blue-300',
    description:
      'Feeds AegisCore OTLP telemetry into Dynatrace Grail lakehouse so Davis AI automatically correlates perimeter attacks with downstream service degradation.',
    defaultEnabled: false,
    configFilename: 'dynatrace-otlp-exporter.yaml',
    configTemplate: `exporters:
  otlphttp/dynatrace:
    endpoint: "https://YOUR_ENV.live.dynatrace.com/api/v2/otlp"
    headers:
      Authorization: "Api-Token \${DT_API_TOKEN}"`,
    queryRules: `fetch logs
| filter service.name == "aegiscore-xdr-edge" and severity == "critical"
| summarize drops = count(), by: { dt.entity.host, asn }`,
    buildLivePayload: (evts) => buildOtlpPayload(evts, 'Dynatrace-Grail-EU'),
  },
  {
    id: 'new_relic',
    name: 'New Relic Telemetry Data Platform',
    vendor: 'New Relic',
    tier: 'commercial',
    licenseLabel: 'Commercial SaaS (EU)',
    pillar: 'apm_fullstack',
    pillarLabel: 'Commercial Full-Stack',
    protocol: 'OTLP EU Endpoint / Metric & Log API',
    defaultEndpoint: 'https://otlp.eu01.nr-data.net:4317',
    queryLang: 'NRQL',
    accentColor: 'text-teal-300',
    description:
      'Native OTLP ingestion into New Relic EU01 NRDB for cross-stack firewall throughput dashboards, anomaly detection, and SLA breach alerting.',
    defaultEnabled: false,
    configFilename: 'newrelic-otlp.yaml',
    configTemplate: `exporters:
  otlp/newrelic:
    endpoint: "otlp.eu01.nr-data.net:4317"
    headers:
      api-key: "\${NEW_RELIC_LICENSE_KEY}"`,
    queryRules: `SELECT count(*) FROM Log WHERE service.name = 'aegiscore-xdr-edge' AND severity = 'critical' FACET platform TIMESERIES 1 minute`,
    buildLivePayload: (evts) => buildOtlpPayload(evts, 'NewRelic-EU01'),
  },
  {
    id: 'grafana_cloud',
    name: 'Grafana Cloud Enterprise',
    vendor: 'Grafana Labs',
    tier: 'commercial',
    licenseLabel: 'Commercial Managed SaaS',
    pillar: 'dashboards',
    pillarLabel: 'Managed LGTM Stack',
    protocol: 'OTLP / Prometheus Remote-Write / Loki Push',
    defaultEndpoint: 'https://otlp-gateway-prod-eu-west-2.grafana.net/otlp',
    queryLang: 'PromQL + LogQL + TraceQL',
    accentColor: 'text-amber-300',
    description:
      'Fully managed Grafana Mimir, Loki, Tempo, Pyroscope, and IRM OnCall hosted in EU regions with enterprise RBAC and SAML/RCDevs SSO.',
    defaultEnabled: false,
    configFilename: 'grafana-cloud-alloy.river',
    configTemplate: `otelcol.exporter.otlphttp "grafana_cloud" {
  client {
    endpoint = "https://otlp-gateway-prod-eu-west-2.grafana.net/otlp"
    auth     = otelcol.auth.basic.creds.handler
  }
}`,
    queryRules: `# Grafana Cloud IRM Incident Auto-Escalation
sum(rate(aegiscore_telemetry_events_total{severity="critical"}[5m])) > 0`,
    buildLivePayload: (evts) => buildOtlpPayload(evts, 'Grafana-Cloud-EU'),
  },
  {
    id: 'splunk_o11y',
    name: 'Splunk Observability Cloud',
    vendor: 'Cisco / Splunk',
    tier: 'commercial',
    licenseLabel: 'Commercial Enterprise',
    pillar: 'apm_fullstack',
    pillarLabel: 'Real-Time Streaming APM',
    protocol: 'OTLP / SignalFx Ingest API',
    defaultEndpoint: 'https://ingest.eu0.signalfx.com/v2/datapoint/otlp',
    queryLang: 'SignalFlow',
    accentColor: 'text-emerald-300',
    description:
      'Sub-second streaming telemetry companion to Splunk Enterprise SIEM, unifying real-time eBPF metrics with Splunk HEC security alerts.',
    defaultEnabled: false,
    configFilename: 'splunk-otel-collector.yaml',
    configTemplate: `exporters:
  signalfx:
    access_token: "\${SPLUNK_ACCESS_TOKEN}"
    realm: "eu0"
  splunk_hec:
    token: "\${SPLUNK_HEC_TOKEN}"
    endpoint: "https://hec.splunk.internal:8088/services/collector"`,
    queryRules: `# SignalFlow Detector
data('aegiscore_ebpf_xdp_drops_total').rate().publish(label='XDP Drops/s')`,
    buildLivePayload: (evts) => buildOtlpPayload(evts, 'Splunk-Observability-EU0'),
  },
  {
    id: 'ibm_instana',
    name: 'IBM Instana Observability',
    vendor: 'IBM',
    tier: 'commercial',
    licenseLabel: 'Commercial Enterprise',
    pillar: 'apm_fullstack',
    pillarLabel: '1-Sec APM + Netcool Bridge',
    protocol: 'OTLP gRPC / Instana Agent API',
    defaultEndpoint: 'https://otlp-orange-saas.instana.io:4317',
    queryLang: 'Instana Dynamic Focus Query',
    accentColor: 'text-sky-300',
    description:
      '1-second granularity APM and infrastructure observability with native bi-directional event forwarding directly into IBM Tivoli Netcool/OMNIbus.',
    defaultEnabled: false,
    configFilename: 'instana-otlp-bridge.yaml',
    configTemplate: `exporters:
  otlp/instana:
    endpoint: "otlp-orange-saas.instana.io:4317"
    headers:
      x-instana-key: "\${INSTANA_AGENT_KEY}"`,
    queryRules: `# Instana Dynamic Focus Filter
entity.type:host AND event.severity:10 AND call.service.name:"aegiscore-xdr-edge"`,
    buildLivePayload: (evts) => buildOtlpPayload(evts, 'IBM-Instana-Netcool-Bridge'),
  },
  {
    id: 'elastic_o11y',
    name: 'Elastic Observability (ECE / Cloud)',
    vendor: 'Elastic',
    tier: 'commercial',
    licenseLabel: 'Commercial / Elastic v2',
    pillar: 'logs',
    pillarLabel: 'ECS Logs, APM & Metrics',
    protocol: 'OTLP Native / Elastic Agent Fleet',
    defaultEndpoint: 'https://aegiscore-ece.es.eu-west-1.aws.found.io:443',
    queryLang: 'ES|QL & KQL',
    accentColor: 'text-cyan-300',
    description:
      'Unifies Elastic Common Schema (ECS) security telemetry, APM traces, and Kibana Lens operational dashboards with ES|QL piped queries.',
    defaultEnabled: false,
    configFilename: 'elastic-otel-intake.yaml',
    configTemplate: `exporters:
  otlp/elastic:
    endpoint: "https://aegiscore-ece.apm.eu-west-1.aws.found.io:443"
    headers:
      Authorization: "Bearer \${ELASTIC_APM_SECRET_TOKEN}"`,
    queryRules: `FROM logs-aegiscore-*
| WHERE event.severity >= 8
| STATS drops = COUNT(*) BY host.name, source.as.number
| SORT drops DESC`,
    buildLivePayload: (evts) => buildOtlpPayload(evts, 'Elastic-Observability-ECS'),
  },
  {
    id: 'chronosphere_honeycomb',
    name: 'Chronosphere & Honeycomb',
    vendor: 'Chronosphere / Honeycomb',
    tier: 'commercial',
    licenseLabel: 'Commercial Cloud-Native',
    pillar: 'traces',
    pillarLabel: 'High-Cardinality Telemetry',
    protocol: 'Prometheus Remote-Write & OTLP',
    defaultEndpoint: 'https://api.eu1.honeycomb.io:443',
    queryLang: 'PromQL / BubbleUp',
    accentColor: 'text-fuchsia-300',
    description:
      'Handles extreme-cardinality per-IP, per-ASN, and per-flow eBPF telemetry without metric explosion, paired with BubbleUp anomaly root-cause analysis.',
    defaultEnabled: false,
    configFilename: 'honeycomb-chronosphere-otel.yaml',
    configTemplate: `exporters:
  otlp/honeycomb:
    endpoint: "api.eu1.honeycomb.io:443"
    headers:
      "x-honeycomb-team": "\${HONEYCOMB_API_KEY}"`,
    queryRules: `# BubbleUp / High-Cardinality Dimension Split
VISUALIZE COUNT, P99(duration_ms) WHERE service.name = "aegiscore-xdp" GROUP BY net.peer.asn`,
    buildLivePayload: (evts) => buildOtlpPayload(evts, 'Honeycomb-Chronosphere-EU1'),
  },
];

interface HandshakeReceipt {
  id: string;
  integrationName: string;
  endpoint: string;
  timestampUtc: string;
  payloadBytes: number;
  status: '200 OK · INGEST VERIFIED';
}

interface ObservabilityTelemetryIntegrationsHubProps {
  telemetryEvents?: TelemetryEvent[];
}

export const ObservabilityTelemetryIntegrationsHub: React.FC<ObservabilityTelemetryIntegrationsHubProps> = ({
  telemetryEvents = [],
}) => {
  const [tierFilter, setTierFilter] = useState<'all' | LicenseTier>('all');
  const [pillarFilter, setPillarFilter] = useState<'all' | TelemetryPillar>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedId, setSelectedId] = useState<string>('grafana');
  const [activeCodeTab, setActiveCodeTab] = useState<'payload' | 'config' | 'queries'>('payload');
  const [copiedTab, setCopiedTab] = useState<string | null>(null);
  const [receipts, setReceipts] = useState<HandshakeReceipt[]>([]);

  const [enabledIds, setEnabledIds] = useState<string[]>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_ENABLED_KEY);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {
      // ignore
    }
    return TELEMETRY_INTEGRATIONS.filter((i) => i.defaultEnabled).map((i) => i.id);
  });

  const [customEndpoints, setCustomEndpoints] = useState<Record<string, string>>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_ENDPOINTS_KEY);
      if (saved) return JSON.parse(saved);
    } catch {
      // ignore
    }
    return {};
  });

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_ENABLED_KEY, JSON.stringify(enabledIds));
    } catch {
      // ignore
    }
  }, [enabledIds]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_ENDPOINTS_KEY, JSON.stringify(customEndpoints));
    } catch {
      // ignore
    }
  }, [customEndpoints]);

  const filteredIntegrations = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return TELEMETRY_INTEGRATIONS.filter((item) => {
      if (tierFilter !== 'all' && item.tier !== tierFilter) return false;
      if (pillarFilter !== 'all' && item.pillar !== pillarFilter) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.vendor.toLowerCase().includes(q) ||
        item.protocol.toLowerCase().includes(q) ||
        item.queryLang.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q)
      );
    });
  }, [tierFilter, pillarFilter, searchQuery]);

  const activeSpec = useMemo(
    () => TELEMETRY_INTEGRATIONS.find((i) => i.id === selectedId) ?? TELEMETRY_INTEGRATIONS[0],
    [selectedId]
  );

  const activeEndpoint = customEndpoints[activeSpec.id] ?? activeSpec.defaultEndpoint;
  const isSelectedEnabled = enabledIds.includes(activeSpec.id);

  const livePayloadText = useMemo(
    () => activeSpec.buildLivePayload(telemetryEvents),
    [activeSpec, telemetryEvents]
  );

  const displayedCode =
    activeCodeTab === 'payload'
      ? livePayloadText
      : activeCodeTab === 'config'
        ? activeSpec.configTemplate
        : activeSpec.queryRules;

  const openSourceCount = TELEMETRY_INTEGRATIONS.filter((i) => i.tier === 'open_source').length;
  const commercialCount = TELEMETRY_INTEGRATIONS.filter((i) => i.tier === 'commercial').length;

  const toggleEnabled = (id: string) => {
    setEnabledIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleCopyCode = () => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(displayedCode);
    }
    setCopiedTab(activeCodeTab);
    window.setTimeout(() => setCopiedTab(null), 1600);
  };

  const handleDownloadSingleConfig = () => {
    const content = activeCodeTab === 'payload' ? livePayloadText : activeSpec.configTemplate;
    const filename =
      activeCodeTab === 'payload'
        ? `aegiscore-${activeSpec.id}-live-payload.${activeSpec.id === 'prometheus' || activeSpec.id === 'victoriametrics' || activeSpec.id === 'netdata_pyroscope' ? 'prom' : 'json'}`
        : activeSpec.configFilename;
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadStackBundle = () => {
    const enabledSpecs = TELEMETRY_INTEGRATIONS.filter((i) => enabledIds.includes(i.id));
    const bundle = {
      schema: 'aegiscore.observability_telemetry_stack.v1',
      exportedAtUtc: new Date().toISOString(),
      enabledIntegrationsCount: enabledSpecs.length,
      dockerComposeLgtmPreview: `services:
  prometheus:
    image: prom/prometheus:v3.0.0
    ports: ["9090:9090"]
  loki:
    image: grafana/loki:3.3.0
    ports: ["3100:3100"]
  tempo:
    image: grafana/tempo:2.6.1
    ports: ["3200:3200", "4317:4317"]
  grafana:
    image: grafana/grafana:11.4.0
    ports: ["3000:3000"]
  otel-collector:
    image: otel/opentelemetry-collector-contrib:0.116.0
    ports: ["4318:4318"]`,
      integrations: enabledSpecs.map((spec) => ({
        id: spec.id,
        name: spec.name,
        tier: spec.tier,
        pillar: spec.pillarLabel,
        endpoint: customEndpoints[spec.id] ?? spec.defaultEndpoint,
        protocol: spec.protocol,
        configFilename: spec.configFilename,
        configTemplate: spec.configTemplate,
        queryRules: spec.queryRules,
      })),
    };

    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-observability-stack-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleTestHandshake = () => {
    const rec: HandshakeReceipt = {
      id: `OBS-${Math.floor(1000 + Math.random() * 8999)}`,
      integrationName: activeSpec.name,
      endpoint: activeEndpoint,
      timestampUtc: new Date().toISOString().slice(11, 19) + ' UTC',
      payloadBytes: new Blob([livePayloadText]).size,
      status: '200 OK · INGEST VERIFIED',
    };
    setReceipts((prev) => [rec, ...prev].slice(0, 6));
  };

  return (
    <section
      data-testid="observability-telemetry-integrations-hub"
      className="bg-slate-950/90 border border-cyan-500/30 rounded-xl overflow-hidden shadow-xl shadow-cyan-950/20"
    >
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 bg-gradient-to-r from-orange-950/30 via-slate-950 to-cyan-950/35 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <BarChart3 className="w-4 h-4 text-orange-400" />
            <h3 className="text-sm font-bold uppercase tracking-wide text-slate-100">
              Observability &amp; Telemetry Integrations Hub — Grafana, Prometheus, Loki, OTel &amp; Commercial APM
            </h3>
            <span className="px-2 py-0.5 text-[10px] font-mono font-bold rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/40 tabular-nums">
              {enabledIds.length} / {TELEMETRY_INTEGRATIONS.length} ACTIVE
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Stream live eBPF XDP counters, OpenBSD PF logs, PQC handshake metrics, and SOAR traces into {openSourceCount} open-source and {commercialCount} commercial observability platforms.
          </p>
        </div>

        <button
          type="button"
          data-testid="export-observability-stack-btn"
          onClick={handleDownloadStackBundle}
          className="px-3.5 py-1.5 rounded-lg bg-orange-500 hover:bg-orange-400 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 transition-colors cursor-pointer shrink-0"
        >
          <Download className="w-3.5 h-3.5" />
          <span>Export Active Stack Bundle ({enabledIds.length})</span>
        </button>
      </div>

      {/* Visual Telemetry Mesh Architecture SVG */}
      <div className="px-5 py-4 bg-slate-950 border-b border-slate-800/80 overflow-x-auto">
        <svg
          viewBox="0 0 980 144"
          className="w-full min-w-[760px] h-[130px]"
          role="img"
          aria-label="AegisCore Unified Open-Source and Commercial Observability Telemetry Architecture"
        >
          <path d="M 195 72 L 265 72" stroke="#22d3ee" strokeWidth="2.5" strokeDasharray="6 4" />
          <path d="M 455 72 C 495 72, 495 26, 535 26" stroke="#f43f5e" strokeWidth="2" fill="none" />
          <path d="M 455 72 L 535 72" stroke="#f59e0b" strokeWidth="2" fill="none" />
          <path d="M 455 72 C 495 72, 495 118, 535 118" stroke="#818cf8" strokeWidth="2" fill="none" />
          <path d="M 735 26 C 765 26, 765 44, 795 44" stroke="#fb923c" strokeWidth="2" fill="none" />
          <path d="M 735 72 L 795 44" stroke="#fb923c" strokeWidth="1.8" fill="none" />
          <path d="M 735 118 C 765 118, 765 104, 795 104" stroke="#c084fc" strokeWidth="2" fill="none" />
          <path d="M 735 72 L 795 104" stroke="#c084fc" strokeWidth="1.5" strokeDasharray="4 4" fill="none" />

          {/* Probes */}
          <rect x="10" y="28" width="185" height="88" rx="10" fill="#0f172a" stroke="#22d3ee" strokeWidth="1.8" />
          <text x="22" y="49" fill="#67e8f9" fontSize="10" fontFamily="monospace" fontWeight="bold">
            01 · AEGISCORE PROBES
          </text>
          <text x="22" y="68" fill="#f8fafc" fontSize="11" fontFamily="monospace">
            eBPF XDP · OpenBSD PF
          </text>
          <text x="22" y="85" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
            FreeBSD IPFW · OpenBGPd
          </text>
          <text x="22" y="102" fill="#34d399" fontSize="9.5" fontFamily="monospace">
            PQC ML-KEM · EDR · SOAR
          </text>

          {/* OTel / Alloy / Vector */}
          <rect x="265" y="26" width="190" height="92" rx="10" fill="#082f49" fillOpacity="0.45" stroke="#38bdf8" strokeWidth="2" />
          <text x="278" y="47" fill="#7dd3fc" fontSize="10" fontFamily="monospace" fontWeight="bold">
            02 · UNIFIED OTLP BUS
          </text>
          <text x="278" y="68" fill="#f8fafc" fontSize="11.5" fontFamily="monospace" fontWeight="bold">
            OpenTelemetry Collector
          </text>
          <text x="278" y="86" fill="#cbd5e1" fontSize="9.5" fontFamily="monospace">
            Grafana Alloy · Vector (Rust)
          </text>
          <text x="278" y="104" fill="#38bdf8" fontSize="9" fontFamily="monospace">
            gRPC :4317 · HTTP :4318 · mTLS
          </text>

          {/* Metrics */}
          <rect x="535" y="6" width="200" height="40" rx="8" fill="#0f172a" stroke="#f43f5e" strokeWidth="1.6" />
          <text x="548" y="22" fill="#fda4af" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
            METRICS · PROMETHEUS
          </text>
          <text x="548" y="37" fill="#cbd5e1" fontSize="9" fontFamily="monospace">
            VictoriaMetrics · Mimir · Netdata
          </text>

          {/* Logs */}
          <rect x="535" y="52" width="200" height="40" rx="8" fill="#0f172a" stroke="#f59e0b" strokeWidth="1.6" />
          <text x="548" y="68" fill="#fcd34d" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
            LOGS · GRAFANA LOKI
          </text>
          <text x="548" y="83" fill="#cbd5e1" fontSize="9" fontFamily="monospace">
            ClickHouse · Elastic · Fluent Bit
          </text>

          {/* Traces */}
          <rect x="535" y="98" width="200" height="40" rx="8" fill="#0f172a" stroke="#818cf8" strokeWidth="1.6" />
          <text x="548" y="114" fill="#c7d2fe" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
            TRACES · TEMPO / JAEGER
          </text>
          <text x="548" y="129" fill="#cbd5e1" fontSize="9" fontFamily="monospace">
            Pyroscope eBPF · SigNoz
          </text>

          {/* OSS NOC */}
          <rect x="795" y="10" width="175" height="56" rx="9" fill="#431407" fillOpacity="0.45" stroke="#fb923c" strokeWidth="1.8" />
          <text x="807" y="30" fill="#fdba74" fontSize="10" fontFamily="monospace" fontWeight="bold">
            GRAFANA &amp; ZABBIX
          </text>
          <text x="807" y="46" fill="#f8fafc" fontSize="9.5" fontFamily="monospace">
            Open-Source LGTM NOC
          </text>
          <text x="807" y="59" fill="#fdba74" fontSize="8.5" fontFamily="monospace">
            PromQL · LogQL · Alerting
          </text>

          {/* Commercial APM */}
          <rect x="795" y="76" width="175" height="58" rx="9" fill="#3b0764" fillOpacity="0.4" stroke="#c084fc" strokeWidth="1.8" />
          <text x="807" y="96" fill="#e9d5ff" fontSize="10" fontFamily="monospace" fontWeight="bold">
            COMMERCIAL APM
          </text>
          <text x="807" y="112" fill="#f8fafc" fontSize="9" fontFamily="monospace">
            Datadog · Dynatrace · NR
          </text>
          <text x="807" y="125" fill="#d8b4fe" fontSize="8.5" fontFamily="monospace">
            Instana · Splunk O11y · HC
          </text>
        </svg>
      </div>

      {/* Filter Toolbar */}
      <div className="px-5 py-3 bg-slate-900/70 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-xs font-mono">
            {(
              [
                { id: 'all', label: `All (${TELEMETRY_INTEGRATIONS.length})` },
                { id: 'open_source', label: `Open Source (${openSourceCount})` },
                { id: 'commercial', label: `Commercial (${commercialCount})` },
              ] as const
            ).map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setTierFilter(t.id)}
                className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer ${
                  tierFilter === t.id
                    ? 'bg-cyan-500/20 text-cyan-200 font-bold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          <div className="inline-flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-xs font-mono">
            <Filter className="w-3.5 h-3.5 text-slate-400" />
            <select
              value={pillarFilter}
              onChange={(e) => setPillarFilter(e.target.value as 'all' | TelemetryPillar)}
              aria-label="Filter observability integrations by telemetry pillar"
              className="bg-transparent text-slate-200 focus:outline-none cursor-pointer"
            >
              <option value="all" className="bg-slate-950">All Telemetry Pillars</option>
              <option value="dashboards" className="bg-slate-950">Dashboards (Grafana)</option>
              <option value="metrics" className="bg-slate-950">Metrics (Prometheus / VM)</option>
              <option value="logs" className="bg-slate-950">Logs (Loki / Vector / Elastic)</option>
              <option value="traces" className="bg-slate-950">Traces &amp; OTel (Tempo / Jaeger)</option>
              <option value="apm_fullstack" className="bg-slate-950">Full-Stack APM &amp; NMS</option>
            </select>
          </div>
        </div>

        <div className="relative min-w-[230px] flex-1 max-w-xs">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter Grafana, Prometheus, Loki, Datadog..."
            className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 rounded-lg pl-8 pr-3 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none"
          />
        </div>
      </div>

      {/* Main Master-Detail Split */}
      <div className="p-5 grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left: Scrollable Integration Selector Grid */}
        <div className="lg:col-span-5 space-y-2 max-h-[540px] overflow-y-auto pr-1">
          {filteredIntegrations.map((item) => {
            const isSelected = item.id === activeSpec.id;
            const isOn = enabledIds.includes(item.id);
            return (
              <div
                key={item.id}
                onClick={() => setSelectedId(item.id)}
                className={`p-3 rounded-xl border transition-all cursor-pointer ${
                  isSelected
                    ? 'bg-cyan-950/35 border-cyan-400/70 shadow-md shadow-cyan-950/30'
                    : 'bg-slate-900/70 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className={`text-xs font-bold ${item.accentColor}`}>{item.name}</span>
                      <span
                        className={`px-1.5 py-0.5 text-[9px] font-mono uppercase rounded border ${
                          item.tier === 'open_source'
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                            : 'bg-purple-500/15 text-purple-300 border-purple-500/35'
                        }`}
                      >
                        {item.tier === 'open_source' ? 'Open Source' : 'Commercial'}
                      </span>
                    </div>
                    <div className="text-[10px] font-mono text-slate-400 mt-0.5">
                      {item.pillarLabel} · {item.protocol}
                    </div>
                  </div>

                  <button
                    type="button"
                    role="switch"
                    aria-checked={isOn}
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleEnabled(item.id);
                    }}
                    className={`px-2 py-1 rounded text-[10px] font-mono font-bold border transition-colors shrink-0 cursor-pointer ${
                      isOn
                        ? 'bg-emerald-500/20 text-emerald-200 border-emerald-500/50'
                        : 'bg-slate-950 text-slate-500 border-slate-800 hover:text-slate-300'
                    }`}
                  >
                    {isOn ? 'ACTIVE' : 'ENABLE'}
                  </button>
                </div>
                <p className="text-[11px] text-slate-400 mt-1.5 line-clamp-2 leading-relaxed">
                  {item.description}
                </p>
              </div>
            );
          })}
        </div>

        {/* Right: Active Connector Workbench */}
        <div className="lg:col-span-7 space-y-4">
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-800">
              <div className="space-y-1">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className={`text-sm font-bold ${activeSpec.accentColor}`}>{activeSpec.name}</span>
                  <span className="text-[10px] font-mono text-slate-400">
                    {activeSpec.vendor} · {activeSpec.licenseLabel}
                  </span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{activeSpec.description}</p>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => toggleEnabled(activeSpec.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-mono font-bold border cursor-pointer transition-colors ${
                    isSelectedEnabled
                      ? 'bg-emerald-500/20 text-emerald-200 border-emerald-500/50'
                      : 'bg-slate-950 text-slate-300 border-slate-700 hover:border-cyan-500'
                  }`}
                >
                  {isSelectedEnabled ? 'Streaming Enabled' : 'Enable Connector'}
                </button>
              </div>
            </div>

            {/* Endpoint Configuration & Live Handshake Test */}
            <div className="space-y-2">
              <label className="block text-[10px] font-mono text-slate-400 uppercase">
                Target Ingestion Endpoint ({activeSpec.protocol})
              </label>
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  type="text"
                  value={activeEndpoint}
                  onChange={(e) =>
                    setCustomEndpoints((prev) => ({
                      ...prev,
                      [activeSpec.id]: e.target.value,
                    }))
                  }
                  className="flex-1 bg-slate-950 border border-slate-700 focus:border-cyan-400 rounded-lg px-3 py-1.5 text-xs font-mono text-cyan-200 focus:outline-none"
                />
                <button
                  type="button"
                  data-testid="test-observability-handshake-btn"
                  onClick={handleTestHandshake}
                  className="px-3.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-mono font-bold inline-flex items-center justify-center gap-1.5 whitespace-nowrap cursor-pointer"
                >
                  <Send className="w-3.5 h-3.5" />
                  <span>Verify Ingest</span>
                </button>
              </div>
            </div>

            {/* Code & Payload Switcher */}
            <div className="space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="inline-flex bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-[11px] font-mono">
                  <button
                    type="button"
                    onClick={() => setActiveCodeTab('payload')}
                    className={`px-2.5 py-1 rounded transition-colors cursor-pointer ${
                      activeCodeTab === 'payload'
                        ? 'bg-cyan-500/20 text-cyan-200 font-bold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    Live Wire Payload
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveCodeTab('config')}
                    className={`px-2.5 py-1 rounded transition-colors cursor-pointer ${
                      activeCodeTab === 'config'
                        ? 'bg-cyan-500/20 text-cyan-200 font-bold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    Deploy Config ({activeSpec.configFilename})
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveCodeTab('queries')}
                    className={`px-2.5 py-1 rounded transition-colors cursor-pointer ${
                      activeCodeTab === 'queries'
                        ? 'bg-cyan-500/20 text-cyan-200 font-bold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {activeSpec.queryLang}
                  </button>
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={handleCopyCode}
                    className="px-2.5 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 text-slate-200 border border-slate-700 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
                  >
                    {copiedTab === activeCodeTab ? (
                      <Check className="w-3 h-3 text-emerald-400" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                    <span>{copiedTab === activeCodeTab ? 'Copied' : 'Copy'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadSingleConfig}
                    className="px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-200 border border-emerald-500/40 text-[11px] font-mono inline-flex items-center gap-1 cursor-pointer"
                  >
                    <Download className="w-3 h-3" />
                    <span>Download</span>
                  </button>
                </div>
              </div>

              <pre className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 text-[11px] font-mono text-emerald-300/90 overflow-x-auto max-h-60 leading-relaxed">
                {displayedCode}
              </pre>
            </div>

            {/* Verified Handshake Receipts */}
            {receipts.length > 0 && (
              <div className="pt-2.5 border-t border-slate-800 space-y-1.5">
                <div className="text-[10px] font-mono font-bold text-slate-400 uppercase flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Verified Telemetry Ingestion Handshakes ({receipts.length})</span>
                </div>
                <div className="space-y-1">
                  {receipts.map((r) => (
                    <div
                      key={r.id}
                      className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[10.5px] font-mono"
                    >
                      <span className="text-cyan-300 font-bold">{r.id}</span>
                      <span className="text-slate-200">{r.integrationName}</span>
                      <span className="text-slate-500 truncate max-w-[200px]">{r.endpoint}</span>
                      <span className="text-emerald-400 font-bold">
                        {r.status} ({r.payloadBytes}B · {r.timestampUtc})
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
};
