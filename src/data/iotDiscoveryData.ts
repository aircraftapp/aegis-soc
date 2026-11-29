export type IotDeviceCategory =
  | 'IP Camera'
  | 'Sensor'
  | 'Industrial Controller'
  | 'Medical / Critical Edge';

export type CredentialAuditStatus =
  | 'DEFAULT_CREDS_EXPOSED'
  | 'LEGACY_PROTOCOL_RISK'
  | 'ROTATED_MTLS_VERIFIED';

export type FirmwarePostureStatus =
  | 'OUTDATED_CRITICAL'
  | 'OUTDATED_WARNING'
  | 'EOL_UNSUPPORTED'
  | 'UP_TO_DATE';

export interface DiscoveredIotDevice {
  id: string;
  hostname: string;
  category: IotDeviceCategory;
  vendor: string;
  model: string;
  ipAddress: string;
  macAddress: string;
  vlan: string;
  location: string;
  protocolStack: string;
  installedFirmware: string;
  latestVendorFirmware: string;
  firmwareStatus: FirmwarePostureStatus;
  firmwareDaysBehind: number;
  credentialStatus: CredentialAuditStatus;
  defaultCredentialFinding: string;
  linkedCves: string[];
  darknetBotnetExposure: {
    flagged: boolean;
    threatFamily: string;
    sourceIntel: string;
    detail: string;
  };
  isQuarantined: boolean;
  lastScannedUtc: string;
}

export const INITIAL_DISCOVERED_IOT_DEVICES: DiscoveredIotDevice[] = [
  {
    id: 'iot-cam-01',
    hostname: 'CAM-PERIM-NORTH-04',
    category: 'IP Camera',
    vendor: 'Hikvision',
    model: 'DS-2CD2143G2-I PoE Dome',
    ipAddress: '10.42.18.14',
    macAddress: '44:19:B6:7A:12:04',
    vlan: 'VLAN 42 (Physical Security)',
    location: 'Paris DC Perimeter Gate North',
    protocolStack: 'RTSP / ONVIF / HTTPS',
    installedFirmware: 'V5.5.800 build 210628',
    latestVendorFirmware: 'V5.7.15 build 260812',
    firmwareStatus: 'OUTDATED_CRITICAL',
    firmwareDaysBehind: 642,
    credentialStatus: 'DEFAULT_CREDS_EXPOSED',
    defaultCredentialFinding:
      'Factory default admin password policy violation detected on ONVIF/HTTP management interface (port 80/554).',
    linkedCves: ['CVE-2021-36260', 'CVE-2025-24813'],
    darknetBotnetExposure: {
      flagged: true,
      threatFamily: 'Mirai / Mozi Variant & IAB Credential List',
      sourceIntel: 'Abuse.ch URLhaus + CISA KEV',
      detail:
        'Exposed RTSP/ONVIF cameras with unrotated vendor credentials are actively harvested by automated IoT botnet scanners and listed in Initial Access Broker dumps.',
    },
    isQuarantined: false,
    lastScannedUtc: '2026-11-29T11:45:00Z',
  },
  {
    id: 'iot-cam-02',
    hostname: 'CAM-PORT-DOCK-11',
    category: 'IP Camera',
    vendor: 'Axis Communications',
    model: 'AXIS Q6135-LE PTZ',
    ipAddress: '10.42.18.29',
    macAddress: 'AC:CC:8E:91:4D:11',
    vlan: 'VLAN 42 (Physical Security)',
    location: 'Marseille Subsea Cable Landing',
    protocolStack: 'ONVIF Profile S / TLS 1.3',
    installedFirmware: 'AXIS OS 11.11.65 LTS',
    latestVendorFirmware: 'AXIS OS 12.1.48 LTS',
    firmwareStatus: 'OUTDATED_WARNING',
    firmwareDaysBehind: 118,
    credentialStatus: 'ROTATED_MTLS_VERIFIED',
    defaultCredentialFinding:
      'Factory credentials rotated; 802.1X EAP-TLS device certificate active.',
    linkedCves: [],
    darknetBotnetExposure: {
      flagged: false,
      threatFamily: 'None Observed',
      sourceIntel: 'Abuse.ch Feodo + CISA KEV',
      detail: 'No active darkweb/botnet exploit signatures matched for current hardened profile.',
    },
    isQuarantined: false,
    lastScannedUtc: '2026-11-29T11:45:00Z',
  },
  {
    id: 'iot-plc-01',
    hostname: 'PLC-SUBSTATION-HV02',
    category: 'Industrial Controller',
    vendor: 'Siemens',
    model: 'SIMATIC S7-1500 CPU 1516-3 PN/DP',
    ipAddress: '10.88.4.102',
    macAddress: '00:1B:1B:44:8F:02',
    vlan: 'VLAN 88 (Purdue Level 1 OT)',
    location: 'Lyon Grid Substation Bay 2',
    protocolStack: 'S7commPlus / PROFINET / OPC-UA',
    installedFirmware: 'V2.9.4',
    latestVendorFirmware: 'V3.1.2 LTS',
    firmwareStatus: 'OUTDATED_CRITICAL',
    firmwareDaysBehind: 495,
    credentialStatus: 'DEFAULT_CREDS_EXPOSED',
    defaultCredentialFinding:
      'Legacy engineering access protection level allows unauthenticated read/write with factory commission PIN.',
    linkedCves: ['CVE-2024-38876', 'CVE-2025-0282'],
    darknetBotnetExposure: {
      flagged: true,
      threatFamily: 'FrostyGoop / Ransomware OT Initial Access',
      sourceIntel: 'CISA ICS Advisories + Ransomware.live OSINT',
      detail:
        'Industrial controllers running unpatched firmware with factory access profiles are actively targeted in European energy extortion campaigns.',
    },
    isQuarantined: false,
    lastScannedUtc: '2026-11-29T11:45:00Z',
  },
  {
    id: 'iot-plc-02',
    hostname: 'RTU-MOXA-WATER-07',
    category: 'Industrial Controller',
    vendor: 'Moxa',
    model: 'MGate MB3180 Modbus Gateway',
    ipAddress: '10.88.4.119',
    macAddress: '00:90:E8:55:2C:07',
    vlan: 'VLAN 88 (Purdue Level 1 OT)',
    location: 'Toulouse Cooling Loop Pump House',
    protocolStack: 'Modbus TCP / Serial RTU / Telnet',
    installedFirmware: 'v2.2 Build 210409',
    latestVendorFirmware: 'v2.6 Build 260518',
    firmwareStatus: 'EOL_UNSUPPORTED',
    firmwareDaysBehind: 820,
    credentialStatus: 'DEFAULT_CREDS_EXPOSED',
    defaultCredentialFinding:
      'Default web console credential (`admin`/`moxa`) and cleartext Telnet daemon enabled on OT segment.',
    linkedCves: ['CVE-2024-9138', 'CVE-2025-24813'],
    darknetBotnetExposure: {
      flagged: true,
      threatFamily: 'ICS/Modbus Extortion & Botnet Relay',
      sourceIntel: 'ANSSI CERT-FR + Abuse.ch ThreatFox',
      detail:
        'Default-credential Modbus gateways are actively scanned for lateral pivot into cooling and water SCADA loops.',
    },
    isQuarantined: false,
    lastScannedUtc: '2026-11-29T11:45:00Z',
  },
  {
    id: 'iot-sens-01',
    hostname: 'SENS-CRYO-BLOODBANK-03',
    category: 'Sensor',
    vendor: 'Sensirion / Advantech',
    model: 'WISE-4012E Cryo Thermal IoT Node',
    ipAddress: '10.64.12.43',
    macAddress: '74:FE:48:33:9A:03',
    vlan: 'VLAN 64 (Clinical IoMT)',
    location: 'CHU Lyon Cold-Chain Vault B',
    protocolStack: 'MQTT / REST / SNMPv2c',
    installedFirmware: 'v1.4.2-legacy',
    latestVendorFirmware: 'v2.1.8-TLS',
    firmwareStatus: 'OUTDATED_CRITICAL',
    firmwareDaysBehind: 510,
    credentialStatus: 'LEGACY_PROTOCOL_RISK',
    defaultCredentialFinding:
      'Default SNMPv2c `public` community string and unauthenticated MQTT publish topic detected.',
    linkedCves: ['CVE-2024-50623'],
    darknetBotnetExposure: {
      flagged: true,
      threatFamily: 'IoMT Telemetry Hijack Watch',
      sourceIntel: 'Ransomware.live Healthcare Sector OSINT',
      detail:
        'Healthcare cold-chain IoT sensors flagged in recent ransomware extortion playbooks targeting hospital logistics.',
    },
    isQuarantined: false,
    lastScannedUtc: '2026-11-29T11:45:00Z',
  },
  {
    id: 'iot-sens-02',
    hostname: 'SENS-HVAC-BACNET-19',
    category: 'Sensor',
    vendor: 'Schneider Electric',
    model: 'SpaceLogic AS-P BMS Sensor Hub',
    ipAddress: '10.45.9.88',
    macAddress: '00:80:F4:21:6B:19',
    vlan: 'VLAN 45 (Building OT / BMS)',
    location: 'Paris HQ Server Hall Aisle 4',
    protocolStack: 'BACnet/IP / HTTPS',
    installedFirmware: 'v4.0.3.122',
    latestVendorFirmware: 'v6.0.2.88 LTS',
    firmwareStatus: 'OUTDATED_WARNING',
    firmwareDaysBehind: 265,
    credentialStatus: 'DEFAULT_CREDS_EXPOSED',
    defaultCredentialFinding:
      'Vendor commissioning service account still active with factory preset password.',
    linkedCves: ['CVE-2024-45337'],
    darknetBotnetExposure: {
      flagged: false,
      threatFamily: 'Credential Stuffing Watch',
      sourceIntel: 'CISA KEV + CERT-FR',
      detail: 'No direct darknet leak confirmed, but factory commissioning credentials present high pivot risk.',
    },
    isQuarantined: false,
    lastScannedUtc: '2026-11-29T11:45:00Z',
  },
  {
    id: 'iot-edge-01',
    hostname: 'IED-GRID-PROTECT-09',
    category: 'Medical / Critical Edge',
    vendor: 'ABB / Hitachi Energy',
    model: 'Relion REC670 IEC 61850 IED',
    ipAddress: '10.88.12.9',
    macAddress: '00:21:C1:88:04:09',
    vlan: 'VLAN 88 (Purdue Level 1 OT)',
    location: 'Bordeaux Renewable Interconnect',
    protocolStack: 'IEC 61850 GOOSE / MMS / TLS 1.3',
    installedFirmware: 'v2.2.6.4 Signed',
    latestVendorFirmware: 'v2.2.6.4 Signed',
    firmwareStatus: 'UP_TO_DATE',
    firmwareDaysBehind: 0,
    credentialStatus: 'ROTATED_MTLS_VERIFIED',
    defaultCredentialFinding:
      'RBAC hardened with hardware token authentication and zero factory accounts.',
    linkedCves: [],
    darknetBotnetExposure: {
      flagged: false,
      threatFamily: 'None Observed',
      sourceIntel: 'CISA ICS + ANSSI CERT-FR',
      detail: 'Firmware hash and IEC 61850 authentication posture verified clean.',
    },
    isQuarantined: false,
    lastScannedUtc: '2026-11-29T11:45:00Z',
  },
  {
    id: 'iot-sens-03',
    hostname: 'SENS-LORAWAN-GW-05',
    category: 'Sensor',
    vendor: 'Kerlink',
    model: 'Wirnet iStation LoRaWAN Gateway',
    ipAddress: '10.45.22.5',
    macAddress: '70:76:FF:02:18:05',
    vlan: 'VLAN 45 (IIoT Edge)',
    location: 'Le Havre Container Yard Tower 5',
    protocolStack: 'LoRaWAN 1.0.4 / WireGuard PQC',
    installedFirmware: 'KerOS 6.1.2',
    latestVendorFirmware: 'KerOS 6.1.2',
    firmwareStatus: 'UP_TO_DATE',
    firmwareDaysBehind: 0,
    credentialStatus: 'ROTATED_MTLS_VERIFIED',
    defaultCredentialFinding:
      'SSH key-only auth enforced; password login and factory accounts disabled.',
    linkedCves: [],
    darknetBotnetExposure: {
      flagged: false,
      threatFamily: 'None Observed',
      sourceIntel: 'Abuse.ch Feodo + CISA KEV',
      detail: 'Operating over WireGuard tunnel with zero exposed management ports.',
    },
    isQuarantined: false,
    lastScannedUtc: '2026-11-29T11:45:00Z',
  },
];

// Additional unmanaged rogue IoT devices surfaced when administrator triggers a deep discovery sweep
export const ROGUE_DISCOVERY_CANDIDATES: DiscoveredIotDevice[] = [
  {
    id: 'iot-rogue-cam-99',
    hostname: 'UNMANAGED-IPC-LOADING-BAY',
    category: 'IP Camera',
    vendor: 'Dahua OEM',
    model: 'IPC-HDW2431T-AS-S2 (Shadow IT)',
    ipAddress: '10.42.18.214',
    macAddress: '3C:EF:8C:62:AA:99',
    vlan: 'VLAN 42 (Physical Security)',
    location: 'Paris DC Loading Bay (Newly Discovered)',
    protocolStack: 'RTSP / HTTP / UPnP',
    installedFirmware: 'V2.800.0000016.0.R',
    latestVendorFirmware: 'V2.840.0000000.28.R',
    firmwareStatus: 'OUTDATED_CRITICAL',
    firmwareDaysBehind: 710,
    credentialStatus: 'DEFAULT_CREDS_EXPOSED',
    defaultCredentialFinding:
      'Shadow IT IP camera discovered via passive ARP/DHCP fingerprinting with active factory default login and UPnP enabled.',
    linkedCves: ['CVE-2021-33044', 'CVE-2024-50623'],
    darknetBotnetExposure: {
      flagged: true,
      threatFamily: 'Mirai / RapperBot DDoS Recruitment',
      sourceIntel: 'Abuse.ch URLhaus + CISA KEV',
      detail:
        'Active botnet wave scanning port 37777/80 on unpatched OEM IP cameras for immediate recruitment.',
    },
    isQuarantined: false,
    lastScannedUtc: new Date().toISOString(),
  },
  {
    id: 'iot-rogue-plc-98',
    hostname: 'UNMANAGED-PLC-GENSET-02',
    category: 'Industrial Controller',
    vendor: 'Unitronics',
    model: 'Vision V570 Backup Generator PLC',
    ipAddress: '10.88.4.201',
    macAddress: '00:13:95:7D:11:98',
    vlan: 'VLAN 88 (Purdue Level 1 OT)',
    location: 'Marseille Backup Generator Room',
    protocolStack: 'PCOM / Modbus TCP (Port 20256)',
    installedFirmware: 'OS 4.08 (16)',
    latestVendorFirmware: 'OS 4.12 (42)',
    firmwareStatus: 'OUTDATED_CRITICAL',
    firmwareDaysBehind: 590,
    credentialStatus: 'DEFAULT_CREDS_EXPOSED',
    defaultCredentialFinding:
      'Factory default PCOM password (`1111`) detected on exposed backup generator PLC interface.',
    linkedCves: ['CVE-2023-6448'],
    darknetBotnetExposure: {
      flagged: true,
      threatFamily: 'CyberAv3ngers / CISA KEV ICS Alert',
      sourceIntel: 'CISA KEV + ANSSI CERT-FR',
      detail:
        'CISA KEV actively warns of threat actors targeting default-credential Unitronics Vision PLCs on port 20256.',
    },
    isQuarantined: false,
    lastScannedUtc: new Date().toISOString(),
  },
];

export interface DefaultCredentialAuditPattern {
  id: string;
  patternLabel: string;
  protocol: string;
  targetClass: string;
  riskSeverity: 'CRITICAL' | 'HIGH';
}

export const DEFAULT_CREDENTIAL_PATTERNS: DefaultCredentialAuditPattern[] = [
  {
    id: 'cred-pat-1',
    patternLabel: 'admin / admin (Factory Web/ONVIF)',
    protocol: 'HTTP / ONVIF / RTSP',
    targetClass: 'IP Cameras & NVRs',
    riskSeverity: 'CRITICAL',
  },
  {
    id: 'cred-pat-2',
    patternLabel: 'admin / moxa (Serial/Modbus Console)',
    protocol: 'HTTP / Telnet (Port 23/80)',
    targetClass: 'Industrial Gateways & RTUs',
    riskSeverity: 'CRITICAL',
  },
  {
    id: 'cred-pat-3',
    patternLabel: 'PCOM PIN 1111 (Factory PLC Access)',
    protocol: 'PCOM / Modbus TCP (Port 20256)',
    targetClass: 'Programmable Logic Controllers',
    riskSeverity: 'CRITICAL',
  },
  {
    id: 'cred-pat-4',
    patternLabel: 'SNMPv2c community "public" / "private"',
    protocol: 'SNMP UDP/161 · Unauth MQTT',
    targetClass: 'Clinical IoMT & Building Sensors',
    riskSeverity: 'HIGH',
  },
  {
    id: 'cred-pat-5',
    patternLabel: 'root / 12345 or vendor commissioning PIN',
    protocol: 'SSH / S7commPlus / BACnet',
    targetClass: 'BMS Hubs & Substation Controllers',
    riskSeverity: 'HIGH',
  },
];

export interface LocalSubnetPreset {
  cidr: string;
  label: string;
  segment: string;
  estimatedHosts: number;
}

export const LOCAL_SUBNET_PRESETS: LocalSubnetPreset[] = [
  {
    cidr: '10.42.18.0/24',
    label: '10.42.18.0/24 · Physical Security (IP Cameras)',
    segment: 'VLAN 42',
    estimatedHosts: 254,
  },
  {
    cidr: '10.88.4.0/24',
    label: '10.88.4.0/24 · Purdue Level 1 OT (PLCs & RTUs)',
    segment: 'VLAN 88',
    estimatedHosts: 254,
  },
  {
    cidr: '10.64.12.0/24',
    label: '10.64.12.0/24 · Clinical IoMT Cold-Chain Sensors',
    segment: 'VLAN 64',
    estimatedHosts: 254,
  },
  {
    cidr: '10.45.0.0/20',
    label: '10.45.0.0/20 · Building BMS & LoRaWAN Gateways',
    segment: 'VLAN 45',
    estimatedHosts: 4094,
  },
  {
    cidr: '192.168.10.0/24',
    label: '192.168.10.0/24 · All Local Managed & Shadow IoT',
    segment: 'Multi-VLAN Sweep',
    estimatedHosts: 254,
  },
];

export interface KnownIotVulnerabilityRecord {
  cveId: string;
  vendorAndClass: string;
  title: string;
  cvssScore: number;
  inCisaKev: boolean;
  involvesDefaultCreds: boolean;
  affectedProtocols: string;
  remediation: string;
}

export const KNOWN_IOT_VULNERABILITY_DB: KnownIotVulnerabilityRecord[] = [
  {
    cveId: 'CVE-2021-36260',
    vendorAndClass: 'Hikvision IP Cameras / NVRs',
    title: 'Unauthenticated Command Injection via Web Server Message Parameter',
    cvssScore: 9.8,
    inCisaKev: true,
    involvesDefaultCreds: true,
    affectedProtocols: 'HTTP / HTTPS / ONVIF',
    remediation: 'Upgrade to V5.7.15+, rotate factory admin credentials, and isolate cameras to VLAN 42 with zero internet egress.',
  },
  {
    cveId: 'CVE-2021-33044',
    vendorAndClass: 'Dahua OEM IP Cameras',
    title: 'Authentication Bypass During Login Sequence Allowing Root Takeover',
    cvssScore: 9.8,
    inCisaKev: true,
    involvesDefaultCreds: true,
    affectedProtocols: 'HTTP / RTSP / Port 37777',
    remediation: 'Quarantine shadow cameras immediately, disable UPnP, and deploy signed V2.840+ firmware.',
  },
  {
    cveId: 'CVE-2023-6448',
    vendorAndClass: 'Unitronics Vision Series PLCs',
    title: 'Factory Default PCOM Password Exploitation on Exposed OT Controllers',
    cvssScore: 9.8,
    inCisaKev: true,
    involvesDefaultCreds: true,
    affectedProtocols: 'PCOM / Modbus TCP (20256)',
    remediation: 'Change default PIN 1111, block external access to TCP/20256, and enforce unidirectional optical diode telemetry.',
  },
  {
    cveId: 'CVE-2024-9138',
    vendorAndClass: 'Moxa MGate / Industrial Gateways',
    title: 'OS Command Injection & Cleartext Telnet Default Account Exposure',
    cvssScore: 9.1,
    inCisaKev: true,
    involvesDefaultCreds: true,
    affectedProtocols: 'Modbus TCP / Telnet / HTTP',
    remediation: 'Disable Telnet, rotate admin/moxa credentials, and flash signed v2.6+ LTS firmware.',
  },
  {
    cveId: 'CVE-2024-38876',
    vendorAndClass: 'Siemens SIMATIC S7-1500 PLCs',
    title: 'Improper Access Control & Legacy Protection Level Bypass',
    cvssScore: 8.8,
    inCisaKev: false,
    involvesDefaultCreds: true,
    affectedProtocols: 'S7commPlus / PROFINET / OPC-UA',
    remediation: 'Upgrade CPU firmware to V3.1.2 LTS and enforce TLS-protected PG/PC engineering certificates.',
  },
  {
    cveId: 'CVE-2025-24813',
    vendorAndClass: 'Embedded HTTP / ONVIF / Modbus Edge',
    title: 'Remote Code Execution via Unhardened Embedded Management Interface',
    cvssScore: 9.4,
    inCisaKev: true,
    involvesDefaultCreds: false,
    affectedProtocols: 'HTTP / REST / ONVIF',
    remediation: 'Restrict management interfaces to ZTNA enclave and deploy vendor security patch immediately.',
  },
  {
    cveId: 'CVE-2024-50623',
    vendorAndClass: 'Clinical IoMT & MQTT Telemetry Nodes',
    title: 'Unauthenticated Telemetry Broker Injection & Credential Harvesting',
    cvssScore: 8.9,
    inCisaKev: true,
    involvesDefaultCreds: true,
    affectedProtocols: 'MQTT / SNMPv2c / REST',
    remediation: 'Disable SNMPv2c public strings, migrate to MQTT over mTLS 1.3, and patch firmware to v2.1.8-TLS.',
  },
  {
    cveId: 'CVE-2024-45337',
    vendorAndClass: 'Schneider Electric BMS / Building OT',
    title: 'SSH Authorization Misconfiguration & Active Commissioning Account',
    cvssScore: 8.2,
    inCisaKev: false,
    involvesDefaultCreds: true,
    affectedProtocols: 'BACnet/IP / SSH / HTTPS',
    remediation: 'Deactivate vendor commissioning credentials and upgrade SpaceLogic hub to v6.0.2.88 LTS.',
  },
];

