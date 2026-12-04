export type SovereignCloudProviderId = 'outscale' | 'scaleway' | 'ionis' | 'ionos' | 'google';

export type OutscaleRegionId = 'cloudgouv-eu-west-1' | 'eu-west-2';

export interface CloudProviderRegionMeta {
  id: string;
  displayName: string;
  iaasEndpoint: string;
  paasEndpoint: string;
  storageEndpoint?: string;
  qualificationLabel: string;
  jurisdiction: string;
  authProtocol: string;
}

export type OutscaleProbeActionId =
  | 'ReadVms'
  | 'ReadVmsHealth'
  | 'ReadNets'
  | 'ReadSecurityGroups'
  | 'ReadApiLogs'
  | 'OksReadClusters'
  | 'OosAuditBuckets';

export interface OutscaleApiProbeSpec {
  id: OutscaleProbeActionId;
  actionLabel: string;
  plane: 'IaaS (OAPI v1)' | 'PaaS (OKS v2)' | 'Storage (OOS S3)';
  httpMethod: 'POST' | 'GET' | 'HEAD';
  endpointPath: string;
  secNumCloudRef: string;
  purpose: string;
  requestPayload: Record<string, unknown>;
  cliCommand: string;
}

export const OUTSCALE_API_PROBE_CATALOGUE: OutscaleApiProbeSpec[] = [
  {
    id: 'ReadVms',
    actionLabel: 'ReadVms',
    plane: 'IaaS (OAPI v1)',
    httpMethod: 'POST',
    endpointPath: '/api/v1/ReadVms',
    secNumCloudRef: 'SecNumCloud 3.2 §12.2 · Dedicated Hardware Tenancy',
    purpose: 'Lists sovereign VMs, verifies Placement.Tenancy="dedicated", NICs, and attached SecurityGroups.',
    requestPayload: {
      Filters: {
        States: ['running'],
        TagKeys: ['AegisCore-Enclave'],
      },
    },
    cliCommand:
      'osc-cli api ReadVms --profile cloudgouv --Filters \'{"States":["running"],"TagKeys":["AegisCore-Enclave"]}\'',
  },
  {
    id: 'ReadVmsHealth',
    actionLabel: 'ReadVmsHealth',
    plane: 'IaaS (OAPI v1)',
    httpMethod: 'POST',
    endpointPath: '/api/v1/ReadVmsHealth',
    secNumCloudRef: 'SecNumCloud 3.2 §16.1 · Availability & LBU Health',
    purpose: 'Polls Load Balancer Unit (LBU) backend instance states across cloudgouv-eu-west-1a/1b/1c.',
    requestPayload: {
      LoadBalancerName: 'aegis-cg-sovereign-lbu',
    },
    cliCommand:
      'osc-cli api ReadVmsHealth --profile cloudgouv --LoadBalancerName "aegis-cg-sovereign-lbu"',
  },
  {
    id: 'ReadNets',
    actionLabel: 'ReadNets',
    plane: 'IaaS (OAPI v1)',
    httpMethod: 'POST',
    endpointPath: '/api/v1/ReadNets',
    secNumCloudRef: 'SecNumCloud 3.2 §12.1 · Isolated Virtual Networks (Nets)',
    purpose: 'Audits private Net (VPC) CIDR blocks, DHCP options sets, and multi-tenant isolation boundaries.',
    requestPayload: {
      Filters: {
        States: ['available'],
      },
    },
    cliCommand:
      'osc-cli api ReadNets --profile cloudgouv --Filters \'{"States":["available"]}\'',
  },
  {
    id: 'ReadSecurityGroups',
    actionLabel: 'ReadSecurityGroups',
    plane: 'IaaS (OAPI v1)',
    httpMethod: 'POST',
    endpointPath: '/api/v1/ReadSecurityGroups',
    secNumCloudRef: 'SecNumCloud 3.2 §12.1 · Zero 0.0.0.0/0 Ingress Drift',
    purpose: 'Inspects stateful virtual firewall rules for unauthorized public CIDR exposure or unapproved ports.',
    requestPayload: {
      Filters: {
        SecurityGroupIds: ['sg-cg-90112a', 'sg-cg-90148c'],
      },
    },
    cliCommand:
      'osc-cli api ReadSecurityGroups --profile cloudgouv --Filters \'{"SecurityGroupIds":["sg-cg-90112a","sg-cg-90148c"]}\'',
  },
  {
    id: 'ReadApiLogs',
    actionLabel: 'ReadApiLogs',
    plane: 'IaaS (OAPI v1)',
    httpMethod: 'POST',
    endpointPath: '/api/v1/ReadApiLogs',
    secNumCloudRef: 'SecNumCloud 3.2 §16.3 · Immutable OMS API Audit Stream',
    purpose: 'Retrieves signed administrative & automated API call logs from the 32-day OUTSCALE OMS buffer.',
    requestPayload: {
      Filters: {
        QueryDateAfter: '2026-12-01T00:00:00Z',
        QueryApiNames: ['oapi', 'eim', 'lbu'],
      },
    },
    cliCommand:
      'osc-cli api ReadApiLogs --profile cloudgouv --Filters \'{"QueryDateAfter":"2026-12-01T00:00:00Z"}\'',
  },
  {
    id: 'OksReadClusters',
    actionLabel: 'GET /api/v2/clusters (OKS)',
    plane: 'PaaS (OKS v2)',
    httpMethod: 'GET',
    endpointPath: '/api/v2/clusters',
    secNumCloudRef: 'SecNumCloud 3.2 §13.1 · Dedicated PaaS Control Plane',
    purpose: 'Verifies OUTSCALE Kubernetes as a Service (OKS) dedicated control planes, etcd encryption, and worker subregions.',
    requestPayload: {
      region: 'cloudgouv-eu-west-1',
      authHeaders: ['Authorization: AWS4-HMAC-SHA256', 'X-OTP-Code: <MFA-TOTP>'],
    },
    cliCommand:
      'curl -sS -H "X-OTP-Code: $OTP" https://api.cloudgouv-eu-west-1.oks.outscale.com/api/v2/clusters',
  },
  {
    id: 'OosAuditBuckets',
    actionLabel: 'OOS S3 Sovereign Storage Audit',
    plane: 'Storage (OOS S3)',
    httpMethod: 'GET',
    endpointPath: '/?list-type=2&prefix=secnumcloud-vault/',
    secNumCloudRef: 'SecNumCloud 3.2 §10.2 · Sovereign Encryption at Rest',
    purpose: 'Checks OUTSCALE Object Storage (OOS) bucket Object Lock (WORM), TLS 1.3 transport, and multi-subregion durability.',
    requestPayload: {
      endpoint: 'https://oos.cloudgouv-eu-west-1.outscale.com',
      bucket: 'aegiscore-secnumcloud-forensic-vault',
      objectLockMode: 'COMPLIANCE',
    },
    cliCommand:
      'aws s3api get-object-lock-configuration --endpoint-url https://oos.cloudgouv-eu-west-1.outscale.com --bucket aegiscore-secnumcloud-forensic-vault',
  },
];

export interface SovereignDeploymentUnit {
  id: string;
  provider: SovereignCloudProviderId;
  name: string;
  layer: 'IaaS VM' | 'PaaS K8s Cluster' | 'Bare Metal / Dedicated';
  region: string;
  subregion: string;
  netId: string;
  instanceOrProfile: string;
  tenancy: string;
  lbuHealthState: 'UP' | 'DOWN' | 'UNKNOWN';
  lbuStateReason: string;
  secNumCloudStatus: 'COMPLIANT' | 'DRIFT_ALERT';
  cpuUtilPct: number;
  memoryUtilPct: number;
  pqcTunnelAttached: string;
  apiSourceMethod: string;
}

export interface SovereignSecurityGroupAudit {
  securityGroupId: string;
  provider: SovereignCloudProviderId;
  securityGroupName: string;
  region: string;
  netId: string;
  inboundSummary: string;
  outboundSummary: string;
  exposedPublicCidr: boolean;
  status: 'COMPLIANT' | 'VIOLATION';
  secNumCloudRuleRef: string;
}

export interface SovereignApiAuditLog {
  requestId: string;
  provider: SovereignCloudProviderId;
  timestamp: string;
  region: string;
  callName: string;
  service: string;
  sourceIp: string;
  authScheme: string;
  statusCode: number;
  latencyMs: number;
  summary: string;
}

export interface SovereignComplianceControl {
  controlId: string;
  domain: string;
  apiMechanism: string;
  status: 'VERIFIED' | 'ATTENTION';
  evidenceNote: string;
}

export interface SovereignCloudProviderDataset {
  id: SovereignCloudProviderId;
  shortName: string;
  fullName: string;
  complianceTag: string;
  description: string;
  docsUrl: string;
  docsLabel: string;
  authProtocol: string;
  auditRetentionLabel: string;
  baselineUptimePct: number;
  baselineLatencyMs: number;
  slaTier: string;
  regions: CloudProviderRegionMeta[];
  deployments: SovereignDeploymentUnit[];
  securityGroups: SovereignSecurityGroupAudit[];
  auditLogs: SovereignApiAuditLog[];
  controls: SovereignComplianceControl[];
  cliTitle: string;
  cliSnippet: string;
  driftTarget: {
    securityGroupId: string;
    deploymentId: string;
    region: string;
    violationSummary: string;
    remediationApiCall: string;
  };
}

export const SOVEREIGN_CLOUD_PROVIDERS: Record<
  SovereignCloudProviderId,
  SovereignCloudProviderDataset
> = {
  outscale: {
    id: 'outscale',
    shortName: '3DS OUTSCALE',
    fullName: '3DS OUTSCALE (Dassault Systèmes)',
    complianceTag: 'ANSSI SecNumCloud 3.2 Qualified',
    description:
      'Monitors 3DS OUTSCALE IaaS virtual machines (ReadVms / ReadVmsHealth), isolated Nets (ReadNets), managed Kubernetes PaaS clusters (OKS v2), Object Storage (OOS), virtual firewalls (ReadSecurityGroups), and OMS audit streams (ReadApiLogs) signed with AWS4-HMAC-SHA256 & X-OTP-Code MFA.',
    docsUrl: 'https://docs.outscale.com/api',
    docsLabel: 'docs.outscale.com/api',
    authProtocol: 'AWS4-HMAC-SHA256 · MFA X-OTP-Code',
    auditRetentionLabel: '32-Day OMS Buffer',
    baselineUptimePct: 99.99,
    baselineLatencyMs: 28,
    slaTier: 'SecNumCloud 3.2 Tier-4',
    regions: [
      {
        id: 'cloudgouv-eu-west-1',
        displayName: 'Paris Sovereign Cloud (SecNumCloud 3.2 · 1a/1b/1c)',
        iaasEndpoint: 'https://api.cloudgouv-eu-west-1.outscale.com/api/v1',
        paasEndpoint: 'https://api.cloudgouv-eu-west-1.oks.outscale.com/api/v2',
        storageEndpoint: 'https://oos.cloudgouv-eu-west-1.outscale.com',
        qualificationLabel: 'ANSSI SecNumCloud 3.2 Qualified',
        jurisdiction: 'France · EU Legal Immunity (Zero Cloud Act Exposure)',
        authProtocol: 'AWS4-HMAC-SHA256',
      },
      {
        id: 'eu-west-2',
        displayName: 'Paris Enterprise Cloud (eu-west-2)',
        iaasEndpoint: 'https://api.eu-west-2.outscale.com/api/v1',
        paasEndpoint: 'https://api.eu-west-2.oks.outscale.com/api/v2',
        storageEndpoint: 'https://oos.eu-west-2.outscale.com',
        qualificationLabel: 'ISO 27001 · HDS · SecNumCloud Aligned',
        jurisdiction: 'France · European Union',
        authProtocol: 'AWS4-HMAC-SHA256',
      },
    ],
    deployments: [
      {
        id: 'i-0a94c8f12e3b',
        provider: 'outscale',
        name: 'aegis-pqc-broker-cg-01',
        layer: 'IaaS VM',
        region: 'cloudgouv-eu-west-1',
        subregion: 'cloudgouv-eu-west-1a',
        netId: 'vpc-cg-88104a',
        instanceOrProfile: 'tinav6.c8r16p1 (Intel Xeon Sovereign)',
        tenancy: 'Dedicated Host',
        lbuHealthState: 'UP',
        lbuStateReason: 'LBU health probe HTTP 200 (1.8 ms)',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 31,
        memoryUtilPct: 48,
        pqcTunnelAttached: 'PQC-TUN-05 (Kyber-1024)',
        apiSourceMethod: 'ReadVms + ReadVmsHealth',
      },
      {
        id: 'i-0b71e2d94a1c',
        provider: 'outscale',
        name: 'aegis-xdr-ingestor-cg-02',
        layer: 'IaaS VM',
        region: 'cloudgouv-eu-west-1',
        subregion: 'cloudgouv-eu-west-1b',
        netId: 'vpc-cg-88104a',
        instanceOrProfile: 'tinav6.c16r32p1 (High-Throughput I/O)',
        tenancy: 'Dedicated Host',
        lbuHealthState: 'UP',
        lbuStateReason: 'LBU health probe HTTP 200 (2.1 ms)',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 46,
        memoryUtilPct: 62,
        pqcTunnelAttached: 'PQC-TUN-01 (Kyber-1024)',
        apiSourceMethod: 'ReadVms + ReadVmsHealth',
      },
      {
        id: 'oks-cg-sovereign-01',
        provider: 'outscale',
        name: 'aegis-soar-controlplane-oks',
        layer: 'PaaS K8s Cluster',
        region: 'cloudgouv-eu-west-1',
        subregion: 'cloudgouv-eu-west-1a/1b',
        netId: 'vpc-cg-88104a',
        instanceOrProfile: 'OKS v1.31 · 6 Dedicated Worker Nodes',
        tenancy: 'Dedicated Control Plane',
        lbuHealthState: 'UP',
        lbuStateReason: 'Dedicated etcd + kube-apiserver healthy (0 mutualization)',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 38,
        memoryUtilPct: 54,
        pqcTunnelAttached: 'PQC-TUN-06 (ML-KEM-768)',
        apiSourceMethod: 'OKS v2 /clusters',
      },
      {
        id: 'oks-eu2-ai-hunter-02',
        provider: 'outscale',
        name: 'aegis-behavioral-ml-oks',
        layer: 'PaaS K8s Cluster',
        region: 'eu-west-2',
        subregion: 'eu-west-2a',
        netId: 'vpc-eu2-44019f',
        instanceOrProfile: 'OKS v1.31 · Dedicated Control Plane + GPU Pool',
        tenancy: 'Dedicated Control Plane',
        lbuHealthState: 'UP',
        lbuStateReason: 'All control-plane pods & GPU inference workers healthy',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 58,
        memoryUtilPct: 67,
        pqcTunnelAttached: 'PQC-TUN-05 (Kyber-1024)',
        apiSourceMethod: 'OKS v2 /clusters',
      },
    ],
    securityGroups: [
      {
        securityGroupId: 'sg-cg-90112a',
        provider: 'outscale',
        securityGroupName: 'aegis-cg-pqc-ingress-strict',
        region: 'cloudgouv-eu-west-1',
        netId: 'vpc-cg-88104a',
        inboundSummary: 'UDP 51820 from 194.26.29.0/24 (Sovereign Peers Only)',
        outboundSummary: 'TCP 443 to Private Net 10.42.0.0/16',
        exposedPublicCidr: false,
        status: 'COMPLIANT',
        secNumCloudRuleRef: 'SecNumCloud 3.2 §12.1 — Network Partitioning',
      },
      {
        securityGroupId: 'sg-cg-90148c',
        provider: 'outscale',
        securityGroupName: 'aegis-cg-oks-controlplane',
        region: 'cloudgouv-eu-west-1',
        netId: 'vpc-cg-88104a',
        inboundSummary: 'TCP 6443 from Bastion 10.42.1.10/32 (mTLS Enforced)',
        outboundSummary: 'Restricted Private Registry & OMS Telemetry',
        exposedPublicCidr: false,
        status: 'COMPLIANT',
        secNumCloudRuleRef: 'SecNumCloud 3.2 §13.1 — Admin Plane Isolation',
      },
      {
        securityGroupId: 'sg-eu2-77410b',
        provider: 'outscale',
        securityGroupName: 'aegis-eu2-audit-relay',
        region: 'eu-west-2',
        netId: 'vpc-eu2-44019f',
        inboundSummary: 'TCP 8443 from 198.51.100.0/28 (AegisCore SOC Gateway)',
        outboundSummary: 'TCP 443 to OUTSCALE Object Storage (OOS) WORM Bucket',
        exposedPublicCidr: false,
        status: 'COMPLIANT',
        secNumCloudRuleRef: 'SecNumCloud 3.2 §10.2 — Cryptographic Transport',
      },
    ],
    auditLogs: [
      {
        requestId: 'req-cg-8f91c2a4-01',
        provider: 'outscale',
        timestamp: '2026-12-01 22:55:14 UTC',
        region: 'cloudgouv-eu-west-1',
        callName: 'ReadVmsHealth',
        service: 'OAPI (IaaS)',
        sourceIp: '194.26.29.11',
        authScheme: 'AWS4-HMAC-SHA256',
        statusCode: 200,
        latencyMs: 34,
        summary: 'Verified 2/2 LBU backend VMs UP in cloudgouv-eu-west-1a/1b',
      },
      {
        requestId: 'req-cg-8f91c2a4-02',
        provider: 'outscale',
        timestamp: '2026-12-01 22:54:42 UTC',
        region: 'cloudgouv-eu-west-1',
        callName: 'ReadSecurityGroups',
        service: 'OAPI (IaaS)',
        sourceIp: '194.26.29.11',
        authScheme: 'AWS4-HMAC-SHA256',
        statusCode: 200,
        latencyMs: 29,
        summary: 'Audited sg-cg-90112a & sg-cg-90148c — 0 permissive 0.0.0.0/0 rules',
      },
      {
        requestId: 'req-cg-8f91c2a4-03',
        provider: 'outscale',
        timestamp: '2026-12-01 22:53:55 UTC',
        region: 'cloudgouv-eu-west-1',
        callName: 'GET /api/v2/clusters',
        service: 'OKS v2 (PaaS)',
        sourceIp: '194.26.29.11',
        authScheme: 'AWS4-HMAC-SHA256 + X-OTP-Code',
        statusCode: 200,
        latencyMs: 41,
        summary: 'Confirmed oks-cg-sovereign-01 dedicated control plane & etcd encryption active',
      },
      {
        requestId: 'req-eu2-7a30e9b1-04',
        provider: 'outscale',
        timestamp: '2026-12-01 22:51:19 UTC',
        region: 'eu-west-2',
        callName: 'ReadApiLogs',
        service: 'OMS (Audit)',
        sourceIp: '194.26.29.11',
        authScheme: 'AWS4-HMAC-SHA256',
        statusCode: 200,
        latencyMs: 52,
        summary: 'Ingested 32-day rolling OMS API audit trail into AegisCore Forensic Vault',
      },
    ],
    controls: [
      {
        controlId: 'SNC-3.2-LEG-01',
        domain: 'EU Legal Immunity & Sovereign Hosting',
        apiMechanism: 'Region pinning to cloudgouv-eu-west-1 (1a/1b/1c · ANSSI SecNumCloud 3.2)',
        status: 'VERIFIED',
        evidenceNote: 'Zero extra-European governance or US Cloud Act exposure.',
      },
      {
        controlId: 'SNC-3.2-IAM-07',
        domain: 'Strong Cryptographic Request Signing & MFA',
        apiMechanism: 'AWS4-HMAC-SHA256 (osc partition) + EIM + X-OTP-Code MFA header',
        status: 'VERIFIED',
        evidenceNote: 'Every OAPI v1 & OKS v2 management call is signed with short-lived scoped credentials and hardware TOTP.',
      },
      {
        controlId: 'SNC-3.2-ISO-04',
        domain: 'Dedicated Control-Plane Isolation (PaaS)',
        apiMechanism: 'OKS v2 GET /api/v2/clusters (Dedicated Kubernetes Control Plane)',
        status: 'VERIFIED',
        evidenceNote: 'Each AegisCore cluster operates on isolated control planes with zero resource mutualization.',
      },
      {
        controlId: 'SNC-3.2-NET-12',
        domain: 'Virtual Firewall & Private Net Partitioning',
        apiMechanism: 'OAPI ReadNets + ReadSecurityGroups (Continuous Drift Sweep)',
        status: 'VERIFIED',
        evidenceNote: 'Continuous drift sweep verifies zero unauthorized public 0.0.0.0/0 ingress rules across private Nets.',
      },
      {
        controlId: 'SNC-3.2-STO-09',
        domain: 'Sovereign WORM Object Storage (OOS)',
        apiMechanism: 'OOS S3-compatible endpoint (oos.cloudgouv-eu-west-1.outscale.com)',
        status: 'VERIFIED',
        evidenceNote: 'Forensic logs & SBOM archives stored with Object Lock COMPLIANCE mode across multi-subregion buckets.',
      },
      {
        controlId: 'SNC-3.2-LOG-16',
        domain: 'Immutable API Activity Auditing',
        apiMechanism: 'OMS ReadApiLogs (AWS4-HMAC-SHA256, 32-day rolling buffer)',
        status: 'VERIFIED',
        evidenceNote: 'Forwarded into AegisCore signed archival vault for 5-year statutory DORA/ANSSI retention.',
      },
    ],
    cliTitle: 'Verified OUTSCALE Endpoints & osc-cli / octl Probes',
    cliSnippet: `# Verify Dedicated Tenancy VMs (cloudgouv-eu-west-1)
osc-cli api ReadVms --profile cloudgouv \\
  --Filters '{"States":["running"]}'

# Verify LBU Backend VM Health (cloudgouv-eu-west-1)
osc-cli api ReadVmsHealth --profile cloudgouv \\
  --LoadBalancerName "aegis-cg-sovereign-lbu"

# Audit Isolated Private Nets & Security Groups
osc-cli api ReadNets --profile cloudgouv
osc-cli api ReadSecurityGroups --profile cloudgouv \\
  --Filters '{"SecurityGroupIds":["sg-cg-90112a"]}'

# Pull 32-Day OMS API Audit Logs (AWS4-HMAC-SHA256)
osc-cli api ReadApiLogs --profile cloudgouv \\
  --Filters '{"QueryDateAfter":"2026-12-01T00:00:00Z"}'`,
    driftTarget: {
      securityGroupId: 'sg-cg-90112a',
      deploymentId: 'i-0a94c8f12e3b',
      region: 'cloudgouv-eu-west-1',
      violationSummary: 'TCP 22 from 0.0.0.0/0 (UNAUTHORIZED PUBLIC DRIFT)',
      remediationApiCall: 'DeleteSecurityGroupRule',
    },
  },

  scaleway: {
    id: 'scaleway',
    shortName: 'Scaleway',
    fullName: 'Scaleway (Iliad Group)',
    complianceTag: 'EU Sovereign · ISO 27001 / HDS · SecNumCloud Trajectory',
    description:
      'Monitors Scaleway Elastic Metal bare-metal nodes, Kubernetes Kapsule PaaS clusters, Private Network VPC security groups, Managed PostgreSQL RDB enclaves, and Audit Trail logs across fr-par and nl-ams.',
    docsUrl: 'https://www.scaleway.com/en/developers/api/',
    docsLabel: 'scaleway.com/developers/api',
    authProtocol: 'X-Auth-Token (IAM Scoped Key)',
    auditRetentionLabel: 'Audit Trail + Object Lock',
    baselineUptimePct: 99.98,
    baselineLatencyMs: 24,
    slaTier: 'EU Sovereign Multi-AZ',
    regions: [
      {
        id: 'fr-par',
        displayName: 'Paris DC5 Sovereign Water-Cooled (fr-par)',
        iaasEndpoint: 'https://api.scaleway.com/instance/v1/zones/fr-par-1',
        paasEndpoint: 'https://api.scaleway.com/k8s/v1/regions/fr-par/clusters',
        qualificationLabel: 'ISO 27001 · HDS · Low-PUE DC5',
        jurisdiction: 'France · Iliad Group EU Sovereignty',
        authProtocol: 'X-Auth-Token (IAM Scoped Key)',
      },
      {
        id: 'nl-ams',
        displayName: 'Amsterdam Sovereign DR Region (nl-ams)',
        iaasEndpoint: 'https://api.scaleway.com/instance/v1/zones/nl-ams-1',
        paasEndpoint: 'https://api.scaleway.com/k8s/v1/regions/nl-ams/clusters',
        qualificationLabel: 'ISO 27001 · GDPR EU Failover',
        jurisdiction: 'Netherlands · European Union',
        authProtocol: 'X-Auth-Token (IAM Scoped Key)',
      },
    ],
    deployments: [
      {
        id: 'em-fr-par-88412',
        provider: 'scaleway',
        name: 'aegis-elastic-metal-pf-01',
        layer: 'Bare Metal / Dedicated',
        region: 'fr-par',
        subregion: 'fr-par-2 (DC5)',
        netId: 'pn-fr-par-aegis-01',
        instanceOrProfile: 'EM-B220E-NVME (Dedicated Bare Metal)',
        tenancy: 'Single-Tenant Physical Metal',
        lbuHealthState: 'UP',
        lbuStateReason: 'BMC & kernel eBPF sensor heartbeat OK (0.9 ms)',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 28,
        memoryUtilPct: 44,
        pqcTunnelAttached: 'PQC-TUN-05 (Kyber-1024)',
        apiSourceMethod: 'GET /baremetal/v1/zones/fr-par-2/servers',
      },
      {
        id: 'k8s-fr-par-kapsule-01',
        provider: 'scaleway',
        name: 'aegis-kapsule-xdr-fr-par',
        layer: 'PaaS K8s Cluster',
        region: 'fr-par',
        subregion: 'fr-par-1/2',
        netId: 'pn-fr-par-aegis-01',
        instanceOrProfile: 'Kapsule v1.31 · Cilium eBPF CNI · 5 Nodes',
        tenancy: 'Private Network VPC Isolated',
        lbuHealthState: 'UP',
        lbuStateReason: 'All Kapsule pools & Cilium policies healthy',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 41,
        memoryUtilPct: 57,
        pqcTunnelAttached: 'PQC-TUN-06 (ML-KEM-768)',
        apiSourceMethod: 'GET /k8s/v1/regions/fr-par/clusters',
      },
      {
        id: 'rdb-fr-par-pg16-01',
        provider: 'scaleway',
        name: 'aegis-sovereign-rdb-pg16',
        layer: 'IaaS VM',
        region: 'fr-par',
        subregion: 'fr-par-2 (DC5)',
        netId: 'pn-fr-par-aegis-01',
        instanceOrProfile: 'Managed PostgreSQL 16 HA · Private Endpoint',
        tenancy: 'Private VPC + TLS 1.3 mTLS',
        lbuHealthState: 'UP',
        lbuStateReason: 'Primary + synchronous standby replication lag 0.4 ms',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 24,
        memoryUtilPct: 51,
        pqcTunnelAttached: 'PQC-TUN-05 (Kyber-1024)',
        apiSourceMethod: 'GET /rdb/v1/regions/fr-par/instances',
      },
      {
        id: 'k8s-nl-ams-dr-02',
        provider: 'scaleway',
        name: 'aegis-kapsule-dr-nl-ams',
        layer: 'PaaS K8s Cluster',
        region: 'nl-ams',
        subregion: 'nl-ams-1',
        netId: 'pn-nl-ams-dr-02',
        instanceOrProfile: 'Kapsule v1.31 · Warm DR Standby Pool',
        tenancy: 'Private Network VPC Isolated',
        lbuHealthState: 'UP',
        lbuStateReason: 'Cross-region encrypted replication verified',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 16,
        memoryUtilPct: 33,
        pqcTunnelAttached: 'PQC-TUN-02 (ML-KEM-768)',
        apiSourceMethod: 'GET /k8s/v1/regions/nl-ams/clusters',
      },
    ],
    securityGroups: [
      {
        securityGroupId: 'scw-sg-par-019',
        provider: 'scaleway',
        securityGroupName: 'scw-aegis-rdb-private-only',
        region: 'fr-par',
        netId: 'pn-fr-par-aegis-01',
        inboundSummary: 'TCP 5432 from 10.220.10.0/24 (Private VPC Only)',
        outboundSummary: 'Encrypted Object Storage WORM Backup Bucket',
        exposedPublicCidr: false,
        status: 'COMPLIANT',
        secNumCloudRuleRef: 'ISO 27001 / SecNumCloud §12.1 — DB Private Isolation',
      },
      {
        securityGroupId: 'scw-sg-ams-044',
        provider: 'scaleway',
        securityGroupName: 'scw-aegis-kapsule-ingress',
        region: 'nl-ams',
        netId: 'pn-nl-ams-dr-02',
        inboundSummary: 'UDP 51820 from 194.26.29.0/24 (PQC Mesh Only)',
        outboundSummary: 'TCP 443 to Scaleway Container Registry (fr-par)',
        exposedPublicCidr: false,
        status: 'COMPLIANT',
        secNumCloudRuleRef: 'EU DORA Art. 9 — Cryptographic Perimeter Control',
      },
    ],
    auditLogs: [
      {
        requestId: 'scw-at-99210a-01',
        provider: 'scaleway',
        timestamp: '2026-12-01 22:56:04 UTC',
        region: 'fr-par',
        callName: 'ListServers (Bare Metal)',
        service: 'Scaleway Elastic Metal API',
        sourceIp: '194.26.29.11',
        authScheme: 'X-Auth-Token (IAM)',
        statusCode: 200,
        latencyMs: 24,
        summary: 'Verified dedicated bare-metal node em-fr-par-88412 online in DC5',
      },
      {
        requestId: 'scw-at-99210a-02',
        provider: 'scaleway',
        timestamp: '2026-12-01 22:54:51 UTC',
        region: 'fr-par',
        callName: 'ListClusters (Kapsule)',
        service: 'Scaleway K8s API v1',
        sourceIp: '194.26.29.11',
        authScheme: 'X-Auth-Token (IAM)',
        statusCode: 200,
        latencyMs: 31,
        summary: 'Confirmed Cilium eBPF network policies active on aegis-kapsule-xdr-fr-par',
      },
      {
        requestId: 'scw-at-99210a-03',
        provider: 'scaleway',
        timestamp: '2026-12-01 22:52:18 UTC',
        region: 'nl-ams',
        callName: 'ListEvents (Audit Trail)',
        service: 'Scaleway Audit Trail',
        sourceIp: '194.26.29.11',
        authScheme: 'X-Auth-Token (IAM)',
        statusCode: 200,
        latencyMs: 28,
        summary: 'Audited IAM key usage & VPC firewall mutations across fr-par and nl-ams',
      },
    ],
    controls: [
      {
        controlId: 'SCW-EU-01',
        domain: 'European Ownership & Data Residency',
        apiMechanism: 'Region lock to fr-par (DC5) and nl-ams (Iliad Group EU)',
        status: 'VERIFIED',
        evidenceNote: '100% EU-incorporated provider with transparent green DC PUE telemetry.',
      },
      {
        controlId: 'SCW-BM-02',
        domain: 'Hardware Isolation on Elastic Metal',
        apiMechanism: 'GET /baremetal/v1/zones/fr-par-2/servers + TPM attestation',
        status: 'VERIFIED',
        evidenceNote: 'Single-tenant bare-metal servers eliminate hypervisor side-channel exposure.',
      },
      {
        controlId: 'SCW-VPC-03',
        domain: 'Private Network & RDB Isolation',
        apiMechanism: 'VPC Private Networks + Managed PostgreSQL Private Endpoints',
        status: 'VERIFIED',
        evidenceNote: 'Zero public IP exposure on database or Kapsule control workloads.',
      },
      {
        controlId: 'SCW-AUD-04',
        domain: 'IAM Audit Trail & Secret Custody',
        apiMechanism: 'Scaleway Audit Trail + Secret Manager + WORM Object Lock',
        status: 'VERIFIED',
        evidenceNote: 'Immutable audit records archived into AegisCore Compliance Vault.',
      },
    ],
    cliTitle: 'Verified Scaleway API & scw CLI Probes',
    cliSnippet: `# Verify Kapsule Kubernetes Health (fr-par)
scw k8s cluster list region=fr-par

# Inspect Elastic Metal Bare-Metal Enclave
scw baremetal server list zone=fr-par-2

# Pull IAM Audit Trail Events
scw audit-trail event list region=fr-par`,
    driftTarget: {
      securityGroupId: 'scw-sg-par-019',
      deploymentId: 'rdb-fr-par-pg16-01',
      region: 'fr-par',
      violationSummary: 'TCP 5432 from 0.0.0.0/0 (PUBLIC POSTGRES EXPOSURE DRIFT)',
      remediationApiCall: 'DELETE /instance/v1/zones/fr-par-1/security_groups/rules',
    },
  },

  ionis: {
    id: 'ionis',
    shortName: 'IONIS',
    fullName: 'IONIS Cyber-Range (EPITA · Epitech · Campus Cyber)',
    complianceTag: 'Campus Cyber FR · Sovereign R&D Sandbox · COMCYBER',
    description:
      'Monitors IONIS Group sovereign cyber-range clusters at EPITA, Epitech, and Campus Cyber—tracking PQC benchmark sandboxes, isolated red-team VLANs, eBPF kernel telemetry labs, and signed research audit trails.',
    docsUrl: 'https://www.ionis-group.com',
    docsLabel: 'ionis-group.com / Campus Cyber',
    authProtocol: 'mTLS X.509 + Hardware YubiKey OIDC',
    auditRetentionLabel: 'Signed Lab Audit Vault',
    baselineUptimePct: 99.95,
    baselineLatencyMs: 19,
    slaTier: 'Academic Cyber-Range SLA',
    regions: [
      {
        id: 'fr-paris-campus-cyber',
        displayName: 'La Défense Campus Cyber Enclave (Paris)',
        iaasEndpoint: 'https://api.campus-cyber.ionis-lab.fr/v1/ranges',
        paasEndpoint: 'https://k8s.campus-cyber.ionis-lab.fr/v1/sandboxes',
        qualificationLabel: 'Campus Cyber Ecosystem · Isolated Red-Team Range',
        jurisdiction: 'France · ANSSI / COMCYBER Aligned Lab',
        authProtocol: 'mTLS X.509 + YubiKey OIDC',
      },
      {
        id: 'fr-kremlin-epita',
        displayName: 'EPITA / Epitech Systems Security Lab (Paris)',
        iaasEndpoint: 'https://api.epita-sec.ionis-lab.fr/v1/nodes',
        paasEndpoint: 'https://k8s.epita-sec.ionis-lab.fr/v1/clusters',
        qualificationLabel: 'PQC & OpenBSD Kernel Benchmark Lab',
        jurisdiction: 'France · European Union',
        authProtocol: 'mTLS X.509 + YubiKey OIDC',
      },
    ],
    deployments: [
      {
        id: 'ionis-cr-cc-01',
        provider: 'ionis',
        name: 'aegis-ionis-pqc-bench-01',
        layer: 'Bare Metal / Dedicated',
        region: 'fr-paris-campus-cyber',
        subregion: 'campus-cyber-rack-b2',
        netId: 'vlan-cc-sandbox-40',
        instanceOrProfile: 'RISC-V + Xeon Hybrid · OpenBSD PF Benchmark Node',
        tenancy: 'Air-Gapped Cyber-Range Metal',
        lbuHealthState: 'UP',
        lbuStateReason: 'ML-KEM-768 / Kyber-1024 harness running 0 packet loss (1.1 ms)',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 44,
        memoryUtilPct: 52,
        pqcTunnelAttached: 'PQC-TUN-06 (ML-KEM-768)',
        apiSourceMethod: 'GET /v1/ranges/ionis-cr-cc-01/health',
      },
      {
        id: 'ionis-k8s-epita-02',
        provider: 'ionis',
        name: 'aegis-epita-soar-sandbox',
        layer: 'PaaS K8s Cluster',
        region: 'fr-kremlin-epita',
        subregion: 'epita-lab-az1',
        netId: 'vlan-epita-redteam-12',
        instanceOrProfile: 'Hardened K8s v1.31 · eBPF Kernel Telemetry Cohort',
        tenancy: 'Isolated Academic Lab Namespace',
        lbuHealthState: 'UP',
        lbuStateReason: 'All red-team containment pods verified isolated from WAN',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 37,
        memoryUtilPct: 49,
        pqcTunnelAttached: 'PQC-TUN-05 (Kyber-1024)',
        apiSourceMethod: 'GET /v1/clusters/ionis-k8s-epita-02',
      },
      {
        id: 'ionis-vm-epitech-03',
        provider: 'ionis',
        name: 'aegis-epitech-kev-correlator',
        layer: 'IaaS VM',
        region: 'fr-paris-campus-cyber',
        subregion: 'campus-cyber-rack-b3',
        netId: 'vlan-cc-sandbox-40',
        instanceOrProfile: 'Debian Hardened · IoT Firmware & CISA KEV Fuzz Node',
        tenancy: 'Dedicated Lab Hypervisor',
        lbuHealthState: 'UP',
        lbuStateReason: 'Signed SBOM verification & CVE scanner pipeline healthy',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 29,
        memoryUtilPct: 41,
        pqcTunnelAttached: 'PQC-TUN-02 (ML-KEM-768)',
        apiSourceMethod: 'GET /v1/ranges/ionis-vm-epitech-03/health',
      },
    ],
    securityGroups: [
      {
        securityGroupId: 'ionis-acl-cc-40',
        provider: 'ionis',
        securityGroupName: 'ionis-campus-cyber-egress-lock',
        region: 'fr-paris-campus-cyber',
        netId: 'vlan-cc-sandbox-40',
        inboundSummary: 'UDP 51820 from 194.26.29.0/24 (AegisCore PQC Mesh Only)',
        outboundSummary: 'Strict Sandbox Containment — Zero Unfiltered WAN Egress',
        exposedPublicCidr: false,
        status: 'COMPLIANT',
        secNumCloudRuleRef: 'Campus Cyber Charter §4.2 — Sandbox Containment',
      },
      {
        securityGroupId: 'ionis-acl-epita-12',
        provider: 'ionis',
        securityGroupName: 'ionis-epita-redteam-vlan-guard',
        region: 'fr-kremlin-epita',
        netId: 'vlan-epita-redteam-12',
        inboundSummary: 'TCP 8443 from Campus Bastion 10.90.1.0/24 (YubiKey mTLS)',
        outboundSummary: 'Isolated Telemetry Forwarder to AegisCore SIEM',
        exposedPublicCidr: false,
        status: 'COMPLIANT',
        secNumCloudRuleRef: 'ANSSI Cyber-Range Isolation & Audit Standard',
      },
    ],
    auditLogs: [
      {
        requestId: 'ionis-lab-44c1-01',
        provider: 'ionis',
        timestamp: '2026-12-01 22:56:11 UTC',
        region: 'fr-paris-campus-cyber',
        callName: 'GET /v1/ranges/health',
        service: 'IONIS Cyber-Range API',
        sourceIp: '194.26.29.11',
        authScheme: 'mTLS X.509',
        statusCode: 200,
        latencyMs: 18,
        summary: 'Verified Campus Cyber ML-KEM-768 / RISC-V benchmark nodes online & air-gapped',
      },
      {
        requestId: 'ionis-lab-44c1-02',
        provider: 'ionis',
        timestamp: '2026-12-01 22:54:28 UTC',
        region: 'fr-kremlin-epita',
        callName: 'VerifySandboxIsolation',
        service: 'EPITA Lab Controller',
        sourceIp: '194.26.29.11',
        authScheme: 'mTLS X.509',
        statusCode: 200,
        latencyMs: 21,
        summary: 'Confirmed 0 lateral egress leaks from red-team cohort namespace vlan-epita-redteam-12',
      },
    ],
    controls: [
      {
        controlId: 'IONIS-CR-01',
        domain: 'Cyber-Range Containment & Zero Egress Leak',
        apiMechanism: 'Hardware VLAN ACL + OpenBSD PF default-deny egress guard',
        status: 'VERIFIED',
        evidenceNote: 'Adversary emulation exercises remain strictly isolated from production networks.',
      },
      {
        controlId: 'IONIS-PQC-02',
        domain: 'Peer-Reviewed Post-Quantum Benchmark Integrity',
        apiMechanism: 'Signed ML-KEM-768 / Kyber-1024 latency telemetry attestation',
        status: 'VERIFIED',
        evidenceNote: 'Produces reproducible academic benchmarks for auditors and institutional investors.',
      },
      {
        controlId: 'IONIS-IAM-03',
        domain: 'Hardware-Backed Operator & Cohort Authentication',
        apiMechanism: 'FIDO2 / YubiKey OIDC + short-lived X.509 mTLS certificates',
        status: 'VERIFIED',
        evidenceNote: 'Every lab session and SOAR playbook run is cryptographically attributed.',
      },
    ],
    cliTitle: 'IONIS Cyber-Range & Campus Cyber Telemetry Probes',
    cliSnippet: `# Verify Campus Cyber PQC Benchmark Node Health
curl --cert aegis-lab.pem --key aegis-lab.key \\
  https://api.campus-cyber.ionis-lab.fr/v1/ranges/health

# Audit Red-Team VLAN Containment Rules (EPITA Lab)
aegis-ctl sandbox verify-isolation --vlan vlan-epita-redteam-12`,
    driftTarget: {
      securityGroupId: 'ionis-acl-cc-40',
      deploymentId: 'ionis-cr-cc-01',
      region: 'fr-paris-campus-cyber',
      violationSummary: 'TCP 4444 Outbound to 0.0.0.0/0 (SANDBOX CONTAINMENT BREACH DRIFT)',
      remediationApiCall: 'POST /v1/ranges/ionis-acl-cc-40/enforce-lockdown',
    },
  },

  ionos: {
    id: 'ionos',
    shortName: 'IONOS Cloud',
    fullName: 'IONOS Cloud (United Internet EU)',
    complianceTag: 'German BSI C5 · GDPR Sovereign · SECA API',
    description:
      'Monitors IONOS Virtual Data Centers (Cloud API v6), Managed Kubernetes PaaS clusters, firewall ACLs, and SECA-compatible European sovereign cloud workloads across Frankfurt (de/fra) and Paris (fr/par).',
    docsUrl: 'https://api.ionos.com/docs/cloud/v6/',
    docsLabel: 'api.ionos.com/docs/cloud/v6',
    authProtocol: 'Bearer JWT / Scoped IAM Token',
    auditRetentionLabel: 'Activity Log + S3 Object Lock',
    baselineUptimePct: 99.97,
    baselineLatencyMs: 26,
    slaTier: 'BSI C5 Sovereign EU',
    regions: [
      {
        id: 'de/fra',
        displayName: 'Frankfurt Sovereign Data Center (de/fra)',
        iaasEndpoint: 'https://api.ionos.com/cloudapi/v6/datacenters',
        paasEndpoint: 'https://api.ionos.com/cloudapi/v6/k8s',
        qualificationLabel: 'BSI C5 Attested · ISO 27001 · GDPR',
        jurisdiction: 'Germany · European Union',
        authProtocol: 'Bearer JWT / Scoped IAM Token',
      },
      {
        id: 'fr/par',
        displayName: 'Paris Sovereign Data Center (fr/par)',
        iaasEndpoint: 'https://api.ionos.com/cloudapi/v6/datacenters',
        paasEndpoint: 'https://api.ionos.com/cloudapi/v6/k8s',
        qualificationLabel: 'EU Sovereign · SECA Interoperable',
        jurisdiction: 'France · European Union',
        authProtocol: 'Bearer JWT / Scoped IAM Token',
      },
    ],
    deployments: [
      {
        id: 'vdc-de-fra-4401',
        provider: 'ionos',
        name: 'aegis-ionos-vdc-core-fra',
        layer: 'IaaS VM',
        region: 'de/fra',
        subregion: 'de/fra-az1',
        netId: 'lan-fra-private-10',
        instanceOrProfile: 'Dedicated Core · 16 vCPU / 64 GB ECC',
        tenancy: 'Dedicated Core Sovereign VDC',
        lbuHealthState: 'UP',
        lbuStateReason: 'NLB health check PASS (1.3 ms) · BSI C5 baseline active',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 34,
        memoryUtilPct: 52,
        pqcTunnelAttached: 'PQC-TUN-05 (Kyber-1024)',
        apiSourceMethod: 'GET /cloudapi/v6/datacenters/{id}/servers',
      },
      {
        id: 'k8s-de-fra-9910',
        provider: 'ionos',
        name: 'aegis-ionos-mk8s-dora',
        layer: 'PaaS K8s Cluster',
        region: 'de/fra',
        subregion: 'de/fra-az1/az2',
        netId: 'lan-fra-private-10',
        instanceOrProfile: 'IONOS Managed K8s v1.31 · Private API Server',
        tenancy: 'Private Control Plane + Encrypted Volumes',
        lbuHealthState: 'UP',
        lbuStateReason: 'All worker nodepools healthy · Zero public endpoints',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 43,
        memoryUtilPct: 59,
        pqcTunnelAttached: 'PQC-TUN-06 (ML-KEM-768)',
        apiSourceMethod: 'GET /cloudapi/v6/k8s/{clusterId}',
      },
      {
        id: 'vdc-fr-par-7782',
        provider: 'ionos',
        name: 'aegis-ionos-seca-bridge-par',
        layer: 'IaaS VM',
        region: 'fr/par',
        subregion: 'fr/par-az1',
        netId: 'lan-par-private-20',
        instanceOrProfile: 'Dedicated Core · SECA Cross-Cloud Relay',
        tenancy: 'Dedicated Core Sovereign VDC',
        lbuHealthState: 'UP',
        lbuStateReason: 'Active Franco-German failover bridge (6.4 ms Paris-Frankfurt)',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 21,
        memoryUtilPct: 38,
        pqcTunnelAttached: 'PQC-TUN-05 (Kyber-1024)',
        apiSourceMethod: 'GET /cloudapi/v6/datacenters/{id}/servers',
      },
    ],
    securityGroups: [
      {
        securityGroupId: 'ionos-fw-fra-01',
        provider: 'ionos',
        securityGroupName: 'ionos-fra-dora-strict-acl',
        region: 'de/fra',
        netId: 'lan-fra-private-10',
        inboundSummary: 'UDP 51820 from 194.26.29.0/24 (Franco-German PQC Mesh)',
        outboundSummary: 'TCP 443 to IONOS S3 Object Storage (de-central)',
        exposedPublicCidr: false,
        status: 'COMPLIANT',
        secNumCloudRuleRef: 'BSI C5 COM-01 / SecNumCloud §12.1 — Strict Ingress',
      },
      {
        securityGroupId: 'ionos-fw-par-02',
        provider: 'ionos',
        securityGroupName: 'ionos-par-seca-gateway',
        region: 'fr/par',
        netId: 'lan-par-private-20',
        inboundSummary: 'TCP 8443 from 10.42.0.0/16 (Private Cross-Connect)',
        outboundSummary: 'Private LAN Replication to de/fra',
        exposedPublicCidr: false,
        status: 'COMPLIANT',
        secNumCloudRuleRef: 'EU DORA Art. 28 — Multi-Cloud Exit Resilience',
      },
    ],
    auditLogs: [
      {
        requestId: 'ionos-log-61a9-01',
        provider: 'ionos',
        timestamp: '2026-12-01 22:55:49 UTC',
        region: 'de/fra',
        callName: 'GET /cloudapi/v6/datacenters',
        service: 'IONOS Cloud API v6',
        sourceIp: '194.26.29.11',
        authScheme: 'Bearer JWT (IAM)',
        statusCode: 200,
        latencyMs: 27,
        summary: 'Verified BSI C5 VDC topology and dedicated-core isolation in de/fra',
      },
      {
        requestId: 'ionos-log-61a9-02',
        provider: 'ionos',
        timestamp: '2026-12-01 22:54:12 UTC',
        region: 'de/fra',
        callName: 'GET /cloudapi/v6/k8s',
        service: 'IONOS Managed K8s API',
        sourceIp: '194.26.29.11',
        authScheme: 'Bearer JWT (IAM)',
        statusCode: 200,
        latencyMs: 33,
        summary: 'Confirmed private API endpoint and encrypted storage volumes on aegis-ionos-mk8s-dora',
      },
      {
        requestId: 'ionos-log-61a9-03',
        provider: 'ionos',
        timestamp: '2026-12-01 22:51:40 UTC',
        region: 'fr/par',
        callName: 'GET /firewallrules',
        service: 'IONOS Cloud API v6',
        sourceIp: '194.26.29.11',
        authScheme: 'Bearer JWT (IAM)',
        statusCode: 200,
        latencyMs: 25,
        summary: 'Audited ionos-fw-fra-01 & ionos-fw-par-02 — zero open public admin ports',
      },
    ],
    controls: [
      {
        controlId: 'BSI-C5-SOU-01',
        domain: 'BSI C5 & European Data Sovereignty',
        apiMechanism: 'Region pinning to de/fra & fr/par (United Internet EU)',
        status: 'VERIFIED',
        evidenceNote: 'Meets German BSI C5 and French/EU sovereign governance requirements.',
      },
      {
        controlId: 'SECA-API-02',
        domain: 'SECA Open Sovereign Cloud Interoperability',
        apiMechanism: 'SECA-aligned provisioning & portable Kubernetes manifests',
        status: 'VERIFIED',
        evidenceNote: 'Prevents single-vendor lock-in under EU DORA concentration rules.',
      },
      {
        controlId: 'IONOS-FW-03',
        domain: 'NIC-Level Stateful Firewall Governance',
        apiMechanism: 'Cloud API v6 /nics/{nicId}/firewallrules continuous sweep',
        status: 'VERIFIED',
        evidenceNote: 'Detects and revokes unauthorized public CIDR exposure automatically.',
      },
    ],
    cliTitle: 'Verified IONOS Cloud API v6 & ionosctl Probes',
    cliSnippet: `# List Sovereign Virtual Data Centers (de/fra & fr/par)
ionosctl datacenter list --output json

# Inspect Managed Kubernetes Cluster Posture
ionosctl k8s cluster list --all

# Audit NIC Firewall Rules for Public Drift
ionosctl firewallrule list --datacenter-id vdc-de-fra-4401`,
    driftTarget: {
      securityGroupId: 'ionos-fw-fra-01',
      deploymentId: 'vdc-de-fra-4401',
      region: 'de/fra',
      violationSummary: 'TCP 3389 from 0.0.0.0/0 (UNAUTHORIZED PUBLIC RDP DRIFT)',
      remediationApiCall: 'DELETE /cloudapi/v6/datacenters/{id}/firewallrules/{ruleId}',
    },
  },

  google: {
    id: 'google',
    shortName: 'Google Cloud / S3NS',
    fullName: 'Google Cloud (Sovereign Controls & S3NS by Thales)',
    complianceTag: 'S3NS SecNumCloud 3.2 · Assured Workloads · Cloud EKM',
    description:
      'Monitors Google Cloud Sovereign Controls & Thales S3NS PREMI3NS deployments—tracking Assured Workloads compliance, GKE private clusters, VPC firewall policies, Cloud EKM external key custody, and Cloud Audit Logs.',
    docsUrl: 'https://cloud.google.com/assured-workloads/docs/reference/rest',
    docsLabel: 'cloud.google.com/assured-workloads',
    authProtocol: 'Workforce Identity Federation / OAuth2 mTLS',
    auditRetentionLabel: 'Cloud Audit Logs (400-Day Admin)',
    baselineUptimePct: 99.99,
    baselineLatencyMs: 31,
    slaTier: 'S3NS SecNumCloud 3.2',
    regions: [
      {
        id: 's3ns-fr-paris',
        displayName: 'S3NS PREMI3NS Trusted Cloud (France · Thales)',
        iaasEndpoint: 'https://compute.s3ns-fr-paris.premi3ns.fr/compute/v1',
        paasEndpoint: 'https://container.s3ns-fr-paris.premi3ns.fr/v1',
        qualificationLabel: 'ANSSI SecNumCloud 3.2 Qualified (S3NS)',
        jurisdiction: 'France · Operated Independently by Thales S3NS',
        authProtocol: 'Workforce Identity Federation (EU)',
      },
      {
        id: 'europe-west9',
        displayName: 'Google Cloud Paris (europe-west9 · Assured Workloads)',
        iaasEndpoint: 'https://compute.googleapis.com/compute/v1/projects/aegis-eu',
        paasEndpoint: 'https://container.googleapis.com/v1/projects/aegis-eu/locations/europe-west9',
        qualificationLabel: 'EU Sovereign Controls · Cloud EKM / CMEK',
        jurisdiction: 'France · EU Data Residency & Personnel Controls',
        authProtocol: 'OAuth2 Service Account + VPC Service Controls',
      },
    ],
    deployments: [
      {
        id: 's3ns-gke-prem-01',
        provider: 'google',
        name: 'aegis-s3ns-premi3ns-gke',
        layer: 'PaaS K8s Cluster',
        region: 's3ns-fr-paris',
        subregion: 's3ns-fr-paris-a/b/c',
        netId: 'vpc-s3ns-trusted-01',
        instanceOrProfile: 'GKE Private Autopilot · Shielded Nodes + EKM',
        tenancy: 'S3NS SecNumCloud 3.2 Trusted Universe',
        lbuHealthState: 'UP',
        lbuStateReason: 'Assured Workloads 0 violations · Thales EKM keys verified',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 36,
        memoryUtilPct: 55,
        pqcTunnelAttached: 'PQC-TUN-05 (Kyber-1024)',
        apiSourceMethod: 'AssuredWorkloads.GetWorkload + GKE v1',
      },
      {
        id: 'gce-ew9-confidential-01',
        provider: 'google',
        name: 'aegis-ew9-confidential-vm',
        layer: 'IaaS VM',
        region: 'europe-west9',
        subregion: 'europe-west9-a',
        netId: 'vpc-ew9-sovereign-01',
        instanceOrProfile: 'c3d-standard-8 (AMD SEV-SNP Confidential VM)',
        tenancy: 'Confidential Computing + VPC-SC Perimeter',
        lbuHealthState: 'UP',
        lbuStateReason: 'SEV-SNP memory encryption attested · VPC-SC active',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 29,
        memoryUtilPct: 47,
        pqcTunnelAttached: 'PQC-TUN-01 (Kyber-1024)',
        apiSourceMethod: 'Compute.Instances.Get + Confidential Attestation',
      },
      {
        id: 'gke-ew9-cti-analytics',
        provider: 'google',
        name: 'aegis-ew9-cti-pipeline-gke',
        layer: 'PaaS K8s Cluster',
        region: 'europe-west9',
        subregion: 'europe-west9-b',
        netId: 'vpc-ew9-sovereign-01',
        instanceOrProfile: 'GKE Private Cluster · Binary Authorization',
        tenancy: 'Assured Workloads EU Folder + CMEK',
        lbuHealthState: 'UP',
        lbuStateReason: 'All signed container images verified by Binary Authorization',
        secNumCloudStatus: 'COMPLIANT',
        cpuUtilPct: 49,
        memoryUtilPct: 61,
        pqcTunnelAttached: 'PQC-TUN-02 (ML-KEM-768)',
        apiSourceMethod: 'Container.Clusters.Get + BinaryAuthorization',
      },
    ],
    securityGroups: [
      {
        securityGroupId: 'gcp-vpcsc-s3ns-01',
        provider: 'google',
        securityGroupName: 's3ns-premi3ns-vpc-sc-perimeter',
        region: 's3ns-fr-paris',
        netId: 'vpc-s3ns-trusted-01',
        inboundSummary: 'Restricted to gcp.restrictServiceUsage & Sovereign PQC IPs',
        outboundSummary: 'VPC Service Controls — Zero Exfiltration Egress',
        exposedPublicCidr: false,
        status: 'COMPLIANT',
        secNumCloudRuleRef: 'SecNumCloud 3.2 (S3NS) — Sovereign Universe Perimeter',
      },
      {
        securityGroupId: 'gcp-fw-ew9-02',
        provider: 'google',
        securityGroupName: 'ew9-confidential-ingress-deny-all',
        region: 'europe-west9',
        netId: 'vpc-ew9-sovereign-01',
        inboundSummary: 'UDP 51820 from 194.26.29.0/24 (Default-Deny All Other)',
        outboundSummary: 'Private Google Access + External HSM EKM Endpoint',
        exposedPublicCidr: false,
        status: 'COMPLIANT',
        secNumCloudRuleRef: 'Assured Workloads EU — Data Residency & Key Custody',
      },
    ],
    auditLogs: [
      {
        requestId: 'gcp-cal-77e2-01',
        provider: 'google',
        timestamp: '2026-12-01 22:56:22 UTC',
        region: 's3ns-fr-paris',
        callName: 'AssuredWorkloads.ListViolations',
        service: 'Assured Workloads API',
        sourceIp: '194.26.29.11',
        authScheme: 'Workforce Identity Federation',
        statusCode: 200,
        latencyMs: 39,
        summary: 'Confirmed 0 sovereignty, data-residency, or service-restriction violations in S3NS',
      },
      {
        requestId: 'gcp-cal-77e2-02',
        provider: 'google',
        timestamp: '2026-12-01 22:55:03 UTC',
        region: 'europe-west9',
        callName: 'CloudKMS.VerifyExternalKey',
        service: 'Cloud EKM (External HSM)',
        sourceIp: '194.26.29.11',
        authScheme: 'OAuth2 mTLS',
        statusCode: 200,
        latencyMs: 22,
        summary: 'Verified European HSM external key custody for europe-west9 confidential VMs',
      },
      {
        requestId: 'gcp-cal-77e2-03',
        provider: 'google',
        timestamp: '2026-12-01 22:53:17 UTC',
        region: 'europe-west9',
        callName: 'Logging.ListLogEntries',
        service: 'Cloud Audit Logs',
        sourceIp: '194.26.29.11',
        authScheme: 'OAuth2 mTLS',
        statusCode: 200,
        latencyMs: 44,
        summary: 'Streamed Admin Activity & Access Transparency logs into AegisCore Forensic Vault',
      },
    ],
    controls: [
      {
        controlId: 'S3NS-SNC-01',
        domain: 'S3NS PREMI3NS SecNumCloud 3.2 Autonomy',
        apiMechanism: 'Independent French Thales S3NS universe + Workforce Identity Federation',
        status: 'VERIFIED',
        evidenceNote: 'Immune from extra-European laws with French operational sovereignty.',
      },
      {
        controlId: 'GCP-AW-02',
        domain: 'Assured Workloads & Service Allowlisting',
        apiMechanism: 'Org Policy gcp.restrictServiceUsage + EU Residency Enforcement',
        status: 'VERIFIED',
        evidenceNote: 'Blocks non-compliant APIs and non-EU regions at organization folder level.',
      },
      {
        controlId: 'GCP-EKM-03',
        domain: 'External Key Management (Cloud EKM) & Confidential VMs',
        apiMechanism: 'AMD SEV-SNP Confidential Computing + External European HSM',
        status: 'VERIFIED',
        evidenceNote: 'Data remains encrypted in use and keys never leave European HSM custody.',
      },
      {
        controlId: 'GCP-VPCSC-04',
        domain: 'VPC Service Controls & Access Transparency',
        apiMechanism: 'VPC-SC Perimeter + Real-Time Access Transparency Audit Logs',
        status: 'VERIFIED',
        evidenceNote: 'Prevents API data exfiltration and logs every administrative access.',
      },
    ],
    cliTitle: 'Verified Google Cloud / S3NS Sovereign Probes',
    cliSnippet: `# Inspect Assured Workloads Sovereignty Violations
gcloud assured workloads violations list \\
  --organization=ORG_ID --location=europe-west9

# Verify VPC Service Controls Perimeter Status
gcloud access-context-manager perimeters describe s3ns_trusted

# Audit External Key Management (EKM) & Firewall Rules
gcloud compute firewall-rules list --filter="network:vpc-ew9-sovereign-01"`,
    driftTarget: {
      securityGroupId: 'gcp-fw-ew9-02',
      deploymentId: 'gce-ew9-confidential-01',
      region: 'europe-west9',
      violationSummary: 'TCP 22 from 0.0.0.0/0 + Unapproved Non-EU Service API Drift',
      remediationApiCall: 'Compute.Firewalls.Delete + AssuredWorkloads.EnforceOrgPolicy',
    },
  },
};

// Backward-compatible exports for existing references
export const OUTSCALE_REGIONS = {
  'cloudgouv-eu-west-1': SOVEREIGN_CLOUD_PROVIDERS.outscale.regions[0],
  'eu-west-2': SOVEREIGN_CLOUD_PROVIDERS.outscale.regions[1],
};
export const INITIAL_OUTSCALE_DEPLOYMENTS = SOVEREIGN_CLOUD_PROVIDERS.outscale.deployments;
export const INITIAL_OUTSCALE_SECURITY_GROUPS = SOVEREIGN_CLOUD_PROVIDERS.outscale.securityGroups;
export const INITIAL_OUTSCALE_OMS_LOGS = SOVEREIGN_CLOUD_PROVIDERS.outscale.auditLogs;
export const SECNUMCLOUD_OUTSCALE_CONTROLS = SOVEREIGN_CLOUD_PROVIDERS.outscale.controls;
