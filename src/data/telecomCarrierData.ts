export type TelecomRegion = 'EUROPE' | 'NORTH_AMERICA' | 'APAC' | 'MENA';

export interface GlobalCarrierProfile {
  id: string;
  name: string;
  hqCountry: string;
  region: TelecomRegion;
  tier: 'Tier-1 Global' | 'Tier-1 Regional';
  subscribersLabel: string;
  coreArchitecture: string;
  regulatoryMandates: string[];
  topSecurityPriorities: string[];
  preferredStandards: string;
  keyFocusTab: '5g_sba_slicing' | 'signaling_fw' | 'lawful_intercept' | 'camara_ddos' | 'oran_nesas_tmf';
}

export interface FiveGSliceItem {
  id: string;
  sst: string;
  name: string;
  tenantType: string;
  upfCluster: string;
  mtlsOauth2Status: 'ENFORCED' | 'ROTATION_DUE';
  suciConcealment: 'ACTIVE' | 'PARTIAL';
  isolationState: 'ISOLATED' | 'DRIFT_ALERT';
  activeSessionsK: number;
  throughputGbps: number;
  seppPolicy: string;
}

export interface SignalingEventItem {
  id: string;
  timestampUtc: string;
  protocol: 'SS7' | 'DIAMETER' | 'GTP-C' | 'GTP-U' | 'HTTP2-SBA';
  interfaceRef: string;
  attackVector: string;
  sourcePlmn: string;
  targetNf: string;
  severity: 'critical' | 'high' | 'medium';
  ratePps: number;
  status: 'DETECTED' | 'RATE_LIMITED' | 'BLOCKED';
}

export interface LawfulInterceptAsset {
  id: string;
  nodeName: string;
  standard: 'ETSI TS 102 232' | '3GPP X1/X2/X3' | 'FCC CALEA' | 'PAW Bastion' | 'OSS/BSS Boundary';
  region: string;
  warrantHashStatus: 'VERIFIED' | 'TAMPER_ALERT';
  adminPlaneIsolation: 'AIRGAPPED_OOB' | 'SHADOW_SESSION_ALERT';
  lastAuditUtc: string;
  telemetrySummary: string;
}

export interface CamaraApiMetric {
  id: string;
  apiName: string;
  camaraSpec: string;
  consumerVertical: string;
  callsPerMin: number;
  fraudBlocked24h: number;
  p99LatencyMs: number;
  status: 'OPERATIONAL' | 'HIGH_FRAUD_SURGE';
}

export interface OranNesasComponent {
  id: string;
  componentName: string;
  layer: 'O-RU / Fronthaul' | 'O-DU / O-CU' | 'Near-RT RIC xApp' | 'SMO rApp' | 'TM Forum ODA' | 'Subsea CLS DAS';
  vendorOrSpec: string;
  assuranceStandard: string;
  ebpfRuntimeHash: string;
  complianceState: 'VERIFIED' | 'REVIEW_REQUIRED';
  detail: string;
}

export const GLOBAL_CARRIER_PROFILES: GlobalCarrierProfile[] = [
  {
    id: 'orange',
    name: 'Orange Group',
    hqCountry: 'France (EU / MEA)',
    region: 'EUROPE',
    tier: 'Tier-1 Global',
    subscribersLabel: '290M+ subscribers · 26 countries',
    coreArchitecture: '5G SA SBA · Subsea CLS (Marseille/Atlantic) · Open RAN · Sovereign Cloud',
    regulatoryMandates: ['LPM OIV / ANSSI', 'NIS2 / RéCyF', 'EU 5G Toolbox', 'ISO 27001', 'HDS'],
    topSecurityPriorities: [
      'LPM PDIS passive detection across 5G SA core & subsea landing stations',
      'SEPP inter-PLMN roaming protection & SS7/Diameter signaling firewall',
      'GSMA Open Gateway CAMARA SIM Swap API monetization for EU banks',
    ],
    preferredStandards: 'GSMA NESAS · O-RAN WG11 · EBIOS-RM · TM Forum ODA',
    keyFocusTab: '5g_sba_slicing',
  },
  {
    id: 'deutsche_telekom',
    name: 'Deutsche Telekom',
    hqCountry: 'Germany (EU / US)',
    region: 'EUROPE',
    tier: 'Tier-1 Global',
    subscribersLabel: '250M+ mobile · 22M broadband',
    coreArchitecture: '5G SA Cloud-Native Core · Multi-Vendor Open RAN · IPX Backbone',
    regulatoryMandates: ['BSI KRITIS', 'NIS2', 'EU CRA', 'ISO 27001', 'DORA ICT'],
    topSecurityPriorities: [
      'Zero Trust 5G SBA mTLS + OAuth2 NRF token enforcement across slices',
      'O-RAN WG11 xApp/rApp eBPF runtime integrity on Near-RT RIC',
      'Carrier-grade terabit BGP Flowspec & RPKI ROA route validation',
    ],
    preferredStandards: '3GPP SCAS · GSMA NESAS · O-RAN WG11 · BSI C5',
    keyFocusTab: 'oran_nesas_tmf',
  },
  {
    id: 'vodafone',
    name: 'Vodafone Group',
    hqCountry: 'United Kingdom (EU / Africa)',
    region: 'EUROPE',
    tier: 'Tier-1 Global',
    subscribersLabel: '330M+ mobile · 180M+ IoT SIMs',
    coreArchitecture: 'Pan-European 5G SA · Massive IoT / mMTC · Open RAN · Subsea',
    regulatoryMandates: ['UK TSA (Telecoms Security Act)', 'NIS2', 'EU 5G Toolbox', 'ISO 27001'],
    topSecurityPriorities: [
      'Massive IoT slice isolation preventing mMTC botnets reaching core UPF',
      'UK TSA Tier-1 management plane PAW hardening & Lawful Intercept vaulting',
      'GTP-U tunnel anomaly detection & SS7/Diameter anti-tracking controls',
    ],
    preferredStandards: 'UK NCSC TSA · GSMA FS.31/FS.36 · O-RAN WG11',
    keyFocusTab: 'signaling_fw',
  },
  {
    id: 'telefonica',
    name: 'Telefónica (Movistar / O2)',
    hqCountry: 'Spain (EU / LATAM)',
    region: 'EUROPE',
    tier: 'Tier-1 Global',
    subscribersLabel: '385M+ accesses · EU & LATAM',
    coreArchitecture: '5G SA Core · Telxius Subsea Cables · Open Gateway APIs',
    regulatoryMandates: ['NIS2', 'ENS Alto (Spain)', 'UK TSA', 'ISO 27001', 'LPM Transit'],
    topSecurityPriorities: [
      'GSMA Open Gateway / CAMARA Number Verification & SIM Swap fraud APIs',
      'Subsea cable DAS optical tamper detection & Layer-1 PQC encryption',
      'Automated TM Forum Open API (Gen5) closed-loop SOC orchestration',
    ],
    preferredStandards: 'CAMARA / GSMA Open Gateway · TM Forum ODA · GSMA NESAS',
    keyFocusTab: 'camara_ddos',
  },
  {
    id: 'bt_group',
    name: 'BT Group (EE / Openreach)',
    hqCountry: 'United Kingdom',
    region: 'EUROPE',
    tier: 'Tier-1 Regional',
    subscribersLabel: '30M+ UK mobile & fiber homes',
    coreArchitecture: 'Converged 5G SA / Fixed Fiber Core · National Critical Infra',
    regulatoryMandates: ['UK TSA Tier-1', 'NCSC CAF', 'ISO 27001', 'DORA Third-Party'],
    topSecurityPriorities: [
      'Strict IT-to-Core Telecom (CT) management plane boundary enforcement',
      'Lawful Intercept mediation audit logging & shadow-admin detection',
      'Automated RPKI invalid drop & terabit DNS/NTP/GTP DDoS scrubbing',
    ],
    preferredStandards: 'UK TSA Code of Practice · 3GPP SCAS · ISO 27005',
    keyFocusTab: 'lawful_intercept',
  },
  {
    id: 'att',
    name: 'AT&T',
    hqCountry: 'United States',
    region: 'NORTH_AMERICA',
    tier: 'Tier-1 Global',
    subscribersLabel: '240M+ wireless · FirstNet Public Safety',
    coreArchitecture: '5G SA Core · FirstNet Band 14 · Nationwide Fiber & Edge',
    regulatoryMandates: ['FCC CALEA', 'CISA Salt Typhoon Advisory', 'NIST CSF 2.0', 'FedRAMP'],
    topSecurityPriorities: [
      'Post-Salt Typhoon CALEA Lawful Intercept isolation & zero-trust PAWs',
      'FirstNet public-safety 5G network slice strict preemption & isolation',
      'BGP hijack prevention, RPKI enforcement & Cisco/Juniper edge hardening',
    ],
    preferredStandards: 'CISA Telecom ZTA · 3GPP TS 33.127 (LI) · NIST SP 800-207',
    keyFocusTab: 'lawful_intercept',
  },
  {
    id: 'verizon',
    name: 'Verizon',
    hqCountry: 'United States',
    region: 'NORTH_AMERICA',
    tier: 'Tier-1 Global',
    subscribersLabel: '145M+ wireless · Global IP Backbone',
    coreArchitecture: '5G Ultra Wideband SA · Private 5G MEC · Global Tier-1 IP Transit',
    regulatoryMandates: ['FCC CALEA / CPNI', 'CISA Directives', 'HIPAA (Healthcare 5G)', 'ISO 27001'],
    topSecurityPriorities: [
      'Carrier-wide CALEA & core router management plane telemetry auditing',
      'Private 5G enterprise/hospital MEC slice encryption (HIPAA + PQC)',
      'Terabit Flowspec DDoS scrubbing & SIM swap port-out fraud blocking',
    ],
    preferredStandards: '3GPP SCAS · GSMA NESAS · NIST FIPS 203/204 PQC',
    keyFocusTab: 'lawful_intercept',
  },
  {
    id: 'tmobile',
    name: 'T-Mobile US',
    hqCountry: 'United States',
    region: 'NORTH_AMERICA',
    tier: 'Tier-1 Regional',
    subscribersLabel: '125M+ subscribers · Nationwide 5G SA',
    coreArchitecture: 'Cloud-Native 5G SA · Direct-to-Cell SATCOM · API-First BSS',
    regulatoryMandates: ['FCC CPNI / SIM Swap Rule', 'CALEA', 'NIST CSF 2.0', 'SOC 2'],
    topSecurityPriorities: [
      'BSS/OSS API BOLA protection & real-time SIM swap / port-out fraud defense',
      '5G SA HTTP/2 SBA API inspection across AMF/SMF/UDM microservices',
      'Direct-to-Cell non-terrestrial network (NTN) SATCOM signaling security',
    ],
    preferredStandards: 'CAMARA APIs · 3GPP NTN Security · OWASP API Top 10',
    keyFocusTab: 'camara_ddos',
  },
  {
    id: 'ntt',
    name: 'NTT (DOCOMO / NTT Global)',
    hqCountry: 'Japan (Global)',
    region: 'APAC',
    tier: 'Tier-1 Global',
    subscribersLabel: '90M+ mobile · Global Tier-1 IP & Subsea',
    coreArchitecture: '5G SA · IOWN All-Photonics Network · OREX Open RAN',
    regulatoryMandates: ['Japan Economic Security Act', 'ISO 27001', 'GSMA NESAS'],
    topSecurityPriorities: [
      'Optical Layer-1 quantum-safe encryption (QKD + ML-KEM) on IOWN/subsea',
      'OREX multi-vendor Open RAN supply-chain SBOM & xApp runtime checks',
      'Global Tier-1 IP transit RPKI ROA & automated DDoS mitigation',
    ],
    preferredStandards: 'O-RAN WG11 · ETSI GS QKD 014 · GSMA NESAS',
    keyFocusTab: 'oran_nesas_tmf',
  },
  {
    id: 'singtel',
    name: 'Singtel Group (Optus / NCS)',
    hqCountry: 'Singapore (APAC)',
    region: 'APAC',
    tier: 'Tier-1 Global',
    subscribersLabel: '780M+ regional group subscribers',
    coreArchitecture: '5G SA Slicing · APAC Subsea Hubs · Sovereign Telco Cloud',
    regulatoryMandates: ['Singapore IMDA Cybersecurity Code', 'MAS TRM', 'ISO 27001'],
    topSecurityPriorities: [
      'Enterprise & Maritime 5G slice SLA isolation with automated NWDAF telemetry',
      'Cross-border IPX Diameter/SEPP roaming firewall across APAC affiliates',
      'Quantum-safe PQC optical corridor protection across APAC subsea cables',
    ],
    preferredStandards: 'IMDA Telco Code · GSMA FS.36 · NIST FIPS 203',
    keyFocusTab: '5g_sba_slicing',
  },
  {
    id: 'airtel_jio',
    name: 'Bharti Airtel / Reliance Jio',
    hqCountry: 'India (APAC / Africa)',
    region: 'APAC',
    tier: 'Tier-1 Global',
    subscribersLabel: '850M+ combined mobile subscribers',
    coreArchitecture: 'Hyperscale 5G SA/NSA · Indigenous 5G Core · National Fiber',
    regulatoryMandates: ['India DoT / TRAI Security Mandate', 'CERT-In 6h Reporting', 'DPDPA 2023'],
    topSecurityPriorities: [
      'Hyperscale GTP-U & SIP/VoNR signaling flood scrubbing (>4 Tbps capacity)',
      'CERT-In 6-hour automated forensic incident reporting & 180-day log vault',
      'Real-time spam, smishing, and SIM-box / SIM-swap telecom fraud blocking',
    ],
    preferredStandards: '3GPP SCAS · CERT-In 180d WORM · GSMA NESAS',
    keyFocusTab: 'signaling_fw',
  },
  {
    id: 'eand_stc',
    name: 'e& (Etisalat) / stc Group',
    hqCountry: 'UAE / Saudi Arabia (MENA)',
    region: 'MENA',
    tier: 'Tier-1 Global',
    subscribersLabel: '220M+ MENA & Europe subscribers',
    coreArchitecture: '5G-Advanced (5.5G) · Sovereign AI Cloud · Red Sea / Gulf Subsea',
    regulatoryMandates: ['UAE NESA / TDRA', 'Saudi NCA ECC / CCC', 'ISO 27001'],
    topSecurityPriorities: [
      'Red Sea & Gulf subsea cable DAS physical tamper monitoring & rerouting',
      '5G-Advanced sovereign enterprise slices with post-quantum mTLS',
      'Unified IT + Core Telecom (CT) autonomous SOAR containment',
    ],
    preferredStandards: 'NCA ECC · UAE NESA · TM Forum Autonomous Networks L4',
    keyFocusTab: 'oran_nesas_tmf',
  },
];

export const INITIAL_5G_SLICES: FiveGSliceItem[] = [
  {
    id: 'SLICE-01-OIV',
    sst: 'SST:1 · SD:0x0104A0',
    name: 'Sovereign Defense / Public Safety (FirstNet & OIV)',
    tenantType: 'Government & Critical Infrastructure',
    upfCluster: 'upf-eu-sov-01 (SR-IOV + ML-KEM-768)',
    mtlsOauth2Status: 'ENFORCED',
    suciConcealment: 'ACTIVE',
    isolationState: 'ISOLATED',
    activeSessionsK: 142,
    throughputGbps: 68.4,
    seppPolicy: 'N32-c/f Mutual TLS + Strict Roaming Deny',
  },
  {
    id: 'SLICE-02-URLLC',
    sst: 'SST:2 · SD:0x0208F1',
    name: 'Industrial OT / Autonomous Robotics (URLLC < 4ms)',
    tenantType: 'Smart Factory & Energy Grid',
    upfCluster: 'upf-fra-mec-02 (DPDK + Cilium eBPF)',
    mtlsOauth2Status: 'ENFORCED',
    suciConcealment: 'ACTIVE',
    isolationState: 'ISOLATED',
    activeSessionsK: 89,
    throughputGbps: 41.2,
    seppPolicy: 'N32-c/f Mutual TLS + Home-Routed Only',
  },
  {
    id: 'SLICE-03-HEALTH',
    sst: 'SST:2 · SD:0x0211C4',
    name: 'Healthcare Telemedicine MEC (HDS / HIPAA ePHI)',
    tenantType: 'Hospital & Connected Medical',
    upfCluster: 'upf-par-hds-03 (AES-256-GCM + PQC)',
    mtlsOauth2Status: 'ENFORCED',
    suciConcealment: 'ACTIVE',
    isolationState: 'ISOLATED',
    activeSessionsK: 64,
    throughputGbps: 29.8,
    seppPolicy: 'Strict EEA Residency + Zero Non-EU Roaming',
  },
  {
    id: 'SLICE-04-MMTC',
    sst: 'SST:3 · SD:0x0399B2',
    name: 'Massive IoT Telemetry (mMTC Smart Meters / Fleet)',
    tenantType: 'Consumer & Utility IoT',
    upfCluster: 'upf-lon-iot-04 (XDP Rate-Shaped)',
    mtlsOauth2Status: 'ROTATION_DUE',
    suciConcealment: 'PARTIAL',
    isolationState: 'DRIFT_ALERT',
    activeSessionsK: 1840,
    throughputGbps: 19.6,
    seppPolicy: 'N32-f JSON Patch Validation + Egress Allowlist',
  },
  {
    id: 'SLICE-05-EMBB',
    sst: 'SST:1 · SD:0x010001',
    name: 'Consumer 5G eMBB & Roaming Wholesale IPX',
    tenantType: 'Retail Mobile & Inbound Roamers',
    upfCluster: 'upf-multi-edge-05 (100GbE Line-Rate)',
    mtlsOauth2Status: 'ENFORCED',
    suciConcealment: 'ACTIVE',
    isolationState: 'ISOLATED',
    activeSessionsK: 4920,
    throughputGbps: 412.5,
    seppPolicy: 'SEPP N32-f Cryptographic Roaming Firewall',
  },
];

export const INITIAL_SIGNALING_EVENTS: SignalingEventItem[] = [
  {
    id: 'SIG-2026-4410',
    timestampUtc: '2026-12-10T03:24:11Z',
    protocol: 'SS7',
    interfaceRef: 'MAP / SIGTRAN STP-PAR-01',
    attackVector: 'Unauthorized SendRoutingInfoForSM + AnyTimeInterrogation burst (silent subscriber geolocation)',
    sourcePlmn: 'GT +380-91-XXXX (Unverified Leased GT)',
    targetNf: 'HLR / UDM-EU-01',
    severity: 'critical',
    ratePps: 1420,
    status: 'DETECTED',
  },
  {
    id: 'SIG-2026-4408',
    timestampUtc: '2026-12-10T03:19:45Z',
    protocol: 'DIAMETER',
    interfaceRef: 'S6a / S6d DRA-FRA-02',
    attackVector: 'Impossible-travel Update-Location-Request (ULR) spoofing active roaming subscriber',
    sourcePlmn: 'Origin-Realm: roaming-hub-untrusted.mnc091',
    targetNf: 'HSS / AUSF-CORE-02',
    severity: 'critical',
    ratePps: 860,
    status: 'DETECTED',
  },
  {
    id: 'SIG-2026-4403',
    timestampUtc: '2026-12-10T03:12:08Z',
    protocol: 'GTP-U',
    interfaceRef: 'N9 / S8 GRX-IPX-01',
    attackVector: 'GTP-in-GTP encapsulated packet injection & TEID hijacking attempting UPF billing bypass',
    sourcePlmn: 'IPX Peer 198.51.100.42 (ASN 64518)',
    targetNf: 'UPF-MULTI-EDGE-05',
    severity: 'high',
    ratePps: 18400,
    status: 'RATE_LIMITED',
  },
  {
    id: 'SIG-2026-4399',
    timestampUtc: '2026-12-10T03:05:31Z',
    protocol: 'HTTP2-SBA',
    interfaceRef: 'Nudm_SDM / Nnrf_AccessToken (SBI)',
    attackVector: 'OAuth2 JWT scope escalation & BOLA query targeting SUPI-to-GPSI mapping on UDM',
    sourcePlmn: 'Internal Rogue Pod (iot-slice-proxy-09)',
    targetNf: 'UDM-SBA-01 / NRF-01',
    severity: 'critical',
    ratePps: 620,
    status: 'BLOCKED',
  },
  {
    id: 'SIG-2026-4394',
    timestampUtc: '2026-12-10T02:58:14Z',
    protocol: 'GTP-C',
    interfaceRef: 'S8-C / N11 Roaming Edge',
    attackVector: 'CreateSessionRequest flood with malformed IMSI/APN causing SMF signaling queue spike',
    sourcePlmn: 'IPX Peer 203.0.113.88',
    targetNf: 'SMF-EU-WEST-01',
    severity: 'high',
    ratePps: 9340,
    status: 'BLOCKED',
  },
];

export const INITIAL_LI_ASSETS: LawfulInterceptAsset[] = [
  {
    id: 'LI-MED-EU-01',
    nodeName: 'li-mediation-par-01 (ETSI HI1/HI2/HI3)',
    standard: 'ETSI TS 102 232',
    region: 'Paris Sovereign Vault',
    warrantHashStatus: 'VERIFIED',
    adminPlaneIsolation: 'AIRGAPPED_OOB',
    lastAuditUtc: '2026-12-10T03:20:00Z',
    telemetrySummary: 'Hardware HSM warrant seal verified · Dual-custody four-eyes active · 0 unauthorized queries.',
  },
  {
    id: 'LI-MED-US-02',
    nodeName: 'calea-admf-ash-02 (3GPP X1/X2/X3)',
    standard: 'FCC CALEA',
    region: 'Ashburn US-East',
    warrantHashStatus: 'VERIFIED',
    adminPlaneIsolation: 'SHADOW_SESSION_ALERT',
    lastAuditUtc: '2026-12-10T03:22:18Z',
    telemetrySummary: 'Salt Typhoon heuristic alert: unexpected SSH jump attempt from OSS provisioning subnet blocked & pending lock.',
  },
  {
    id: 'LI-PAW-03',
    nodeName: 'paw-core-admin-quorum-03',
    standard: 'PAW Bastion',
    region: 'Frankfurt / London OOB',
    warrantHashStatus: 'VERIFIED',
    adminPlaneIsolation: 'AIRGAPPED_OOB',
    lastAuditUtc: '2026-12-10T03:18:40Z',
    telemetrySummary: 'Hardware FIDO2 + TPM 2.0 attested Privileged Access Workstations · Zero corporate IT lateral path.',
  },
  {
    id: 'LI-OSS-04',
    nodeName: 'oss-bss-core-diode-04',
    standard: 'OSS/BSS Boundary',
    region: 'EU / North America Transit',
    warrantHashStatus: 'VERIFIED',
    adminPlaneIsolation: 'AIRGAPPED_OOB',
    lastAuditUtc: '2026-12-10T03:21:05Z',
    telemetrySummary: 'IT-to-CT convergence firewall active · Blocking M365/Ticketing identity reuse on core routers.',
  },
];

export const INITIAL_CAMARA_APIS: CamaraApiMetric[] = [
  {
    id: 'camara-sim-swap',
    apiName: 'SIM Swap Check & Retrieve Date',
    camaraSpec: 'GSMA Open Gateway · CAMARA v0.4',
    consumerVertical: 'Tier-1 Retail Banking & Payment 2FA',
    callsPerMin: 18420,
    fraudBlocked24h: 1284,
    p99LatencyMs: 34,
    status: 'HIGH_FRAUD_SURGE',
  },
  {
    id: 'camara-num-verify',
    apiName: 'Number Verification (Silent Auth)',
    camaraSpec: 'GSMA Open Gateway · CAMARA v1.0',
    consumerVertical: 'Fintech Onboarding & Anti-Phishing',
    callsPerMin: 31650,
    fraudBlocked24h: 842,
    p99LatencyMs: 28,
    status: 'OPERATIONAL',
  },
  {
    id: 'camara-loc-verify',
    apiName: 'Device Location Verification',
    camaraSpec: 'GSMA Open Gateway · CAMARA v1.0',
    consumerVertical: 'Card-Present Fraud & Fleet Logistics',
    callsPerMin: 12180,
    fraudBlocked24h: 419,
    p99LatencyMs: 41,
    status: 'OPERATIONAL',
  },
  {
    id: 'camara-qod',
    apiName: 'Quality on Demand (QoD) Slice Boost',
    camaraSpec: 'GSMA Open Gateway · CAMARA v0.10',
    consumerVertical: 'Remote Surgery, Broadcast & Drones',
    callsPerMin: 4290,
    fraudBlocked24h: 37,
    p99LatencyMs: 22,
    status: 'OPERATIONAL',
  },
];

export const DDOS_SCRUBBING_SERIES = [
  { window: '-50m', cleanTbps: 4.1, scrubbedTbps: 0.42, signalingKpps: 180 },
  { window: '-40m', cleanTbps: 4.3, scrubbedTbps: 0.58, signalingKpps: 210 },
  { window: '-30m', cleanTbps: 4.2, scrubbedTbps: 1.95, signalingKpps: 640 },
  { window: '-20m', cleanTbps: 4.4, scrubbedTbps: 3.18, signalingKpps: 1120 },
  { window: '-10m', cleanTbps: 4.5, scrubbedTbps: 2.04, signalingKpps: 590 },
  { window: 'Now', cleanTbps: 4.6, scrubbedTbps: 0.88, signalingKpps: 245 },
];

export const INITIAL_ORAN_NESAS_COMPONENTS: OranNesasComponent[] = [
  {
    id: 'ORAN-RIC-01',
    componentName: 'Near-RT RIC · Traffic Steering xApp v3.4',
    layer: 'Near-RT RIC xApp',
    vendorOrSpec: 'O-RAN E2 Interface · Kubernetes CNF',
    assuranceStandard: 'O-RAN WG11 · eBPF LSM Runtime',
    ebpfRuntimeHash: 'sha256:9f3a81c4...e82b',
    complianceState: 'VERIFIED',
    detail: 'Signed Cosign image · Read-only rootfs · Zero unauthorized E2SM-KPM control writes.',
  },
  {
    id: 'ORAN-FH-02',
    componentName: 'Open Fronthaul 7.2x O-RU / O-DU M-Plane',
    layer: 'O-RU / Fronthaul',
    vendorOrSpec: 'NETCONF / SSHv2 + TLS 1.3 + PTP IEEE 1588',
    assuranceStandard: 'O-RAN WG11 · GSMA NESAS SCAS',
    ebpfRuntimeHash: 'sha256:4b12d9e0...1a04',
    complianceState: 'VERIFIED',
    detail: 'MACsec 256-bit fronthaul encryption active · GNSS PTP spoofing holdover verified.',
  },
  {
    id: 'ORAN-SMO-03',
    componentName: 'SMO Energy-Optimization rApp (3rd-Party)',
    layer: 'SMO rApp',
    vendorOrSpec: 'O-RAN O1 / A1 Policy Interface',
    assuranceStandard: 'O-RAN WG11 · EU CRA SBOM',
    ebpfRuntimeHash: 'sha256:7d44e1a2...c09f',
    complianceState: 'REVIEW_REQUIRED',
    detail: 'Pending O1 RBAC least-privilege scoping & CycloneDX SBOM CVE-2026-1842 patch check.',
  },
  {
    id: 'TMF-ODA-04',
    componentName: 'TM Forum Open API Gateway (TMF620/622/642)',
    layer: 'TM Forum ODA',
    vendorOrSpec: 'ODA Gen5 Event-Driven BSS/OSS Fabric',
    assuranceStandard: 'TM Forum IG1252 · OWASP API Top 10',
    ebpfRuntimeHash: 'sha256:2e91f8b3...77a1',
    complianceState: 'VERIFIED',
    detail: 'Closed-loop autonomous orchestration guardrails active (prompt-injection & BOLA shield).',
  },
  {
    id: 'SUBSEA-DAS-05',
    componentName: 'Subsea CLS Distributed Acoustic Sensing (DAS)',
    layer: 'Subsea CLS DAS',
    vendorOrSpec: 'Marseille / Miami / Singapore Fiber Trunks',
    assuranceStandard: 'LPM OIV · ITU-T L.1300 · Optical L1 PQC',
    ebpfRuntimeHash: 'sha256:6c80a5f9...d412',
    complianceState: 'VERIFIED',
    detail: 'Continuous anchor-drag & seismic optical backscatter telemetry · <50ms automatic optical reroute.',
  },
];
