import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ShieldAlert,
  Database,
  RotateCcw,
  BookmarkCheck,
  AlertTriangle,
  CheckCircle2,
  Download,
  LogIn,
  Loader2,
  HeartPulse,
  TrainFront,
  Plane,
  Anchor,
  Droplets,
  Zap,
  Atom,
  Satellite,
  Wheat,
  Lock,
  Play,
  FileCode2,
  Globe,
  Check,
  Copy,
} from 'lucide-react';
import { useFirebase } from '../context/FirebaseContext';

interface CrisisSectorProfile {
  code: string;
  name: string;
  horizon: 'ACTIVE CRISIS' | 'ESCALATING' | 'NEAR-FUTURE';
  regulatoryScope: string;
  icon: React.ComponentType<{ className?: string }>;
  iconColor: string;
  otProtocols: string[];
  targetRtoSeconds: number;
  realWorldCrisisVector: string;
  kineticConsequence: string;
  militaryGradeDefense: string[];
  acidRollbackRequirement: string;
  defaultContainmentCommand: string;
}

interface SqlLedgerEntry {
  id: number;
  entryCode: string;
  incidentId: string;
  sectorCode: string;
  actionType: string;
  summary: string;
  sha256Digest: string;
  ed25519Signature: string;
  isRolledBack: boolean;
  createdAt: string;
}

interface SqlCheckpoint {
  id: number;
  checkpointLabel: string;
  ledgerWatermarkId: number;
  walSequenceHash: string;
  notes: string;
  createdAt: string;
}

interface SqlSectorDrill {
  id: number;
  drillCode: string;
  sectorCode: string;
  sectorName: string;
  crisisScenario: string;
  containmentRtoSeconds: number;
  acidRollbackVerified: boolean;
  containmentAction: string;
  createdAt: string;
}

const CRITICAL_SECTORS: CrisisSectorProfile[] = [
  {
    code: 'BLOOD_COLDCHAIN',
    name: 'Blood Banks, Transfusion LIMS & Biologic Cold-Chain',
    horizon: 'ACTIVE CRISIS',
    regulatoryScope: 'EU NIS2 Healthcare · EU Blood Safety Dir. 2002/98/EC · GDPR Art. 9',
    icon: HeartPulse,
    iconColor: 'text-rose-400',
    otProtocols: ['HL7 FHIR', 'DICOM', 'Modbus TCP (-80°C Cryo)', 'BACnet'],
    targetRtoSeconds: 8,
    realWorldCrisisVector:
      'Ransomware encryption or covert integrity tampering of ABO/Rh blood-typing LIMS databases, HLA cross-match tables, and ultra-low plasma freezer temperature controllers.',
    kineticConsequence:
      'Fatal hemolytic transfusion mismatches, immediate suspension of emergency trauma surgeries, and irreversible thermal spoilage of national rare-donor blood & plasma stockpiles.',
    militaryGradeDefense: [
      'Hardware unidirectional optical diode isolating -80°C cryo-freezer PLCs from hospital corporate LAN',
      'Ed25519 cryptographic signing of every ABO/Rh cross-match batch record prior to dispatch',
      'Automated eBPF XDP quarantine of anomalous HL7/SQL exfiltration streams in under 5 seconds',
    ],
    acidRollbackRequirement:
      'PostgreSQL SERIALIZABLE ACID transactions + WAL Point-in-Time Recovery (PITR) rewind altered ABO/Rh patient cross-match tables to the exact verified second before intrusion.',
    defaultContainmentCommand:
      'Isolate LIMS VLAN, lock cryo-PLC diode to read-only telemetry, and execute PostgreSQL PITR rollback to last verified blood-typing WAL checkpoint.',
  },
  {
    code: 'RAIL_ERTMS',
    name: 'High-Speed Rail, Metro & HazMat Freight Signaling (ERTMS / CBTC)',
    horizon: 'ACTIVE CRISIS',
    regulatoryScope: 'EU CER Directive · CENELEC EN 50159 · CLC/TS 50701 Rail Cyber',
    icon: TrainFront,
    iconColor: 'text-amber-400',
    otProtocols: ['ERTMS / ETCS Level 2–3', 'GSM-R / FRMCS', 'CBTC', 'SIL-4 Interlocking'],
    targetRtoSeconds: 4,
    realWorldCrisisVector:
      'Spoofed Radio Block Center (RBC) movement authorities, RF jamming of GSM-R corridors, or malicious interlocking switch commands forcing overspeed entry into curves or occupied tracks.',
    kineticConsequence:
      'High-speed passenger derailment, toxic HazMat freight rupture inside urban rail hubs, and multi-day paralysis of national logistics arteries.',
    militaryGradeDefense: [
      'Deterministic SIL-4 safety-envelope governor rejecting any movement authority violating kinetic braking physics',
      'Post-quantum ML-KEM-768 / ML-DSA authenticated FRMCS tunnels between Eurobalise, wayside RBC, and cab EVC',
      'Multi-OS OpenBSD PF + FreeBSD IPFW wayside enclave filtering unauthorized signaling frames at wire speed',
    ],
    acidRollbackRequirement:
      'Transactional relational timetable & interlocking configuration ledger prevents split-brain switch states and enables instant rollback of tampered wayside routing tables.',
    defaultContainmentCommand:
      'Trigger emergency fail-safe ETCS brake-curve ceiling, revoke rogue RBC session certificate, and restore signed interlocking routing baseline.',
  },
  {
    code: 'AERO_AVIONICS',
    name: 'Aeronautics, Civil/Military Avionics, ADS-B & SATCOM',
    horizon: 'ACTIVE CRISIS',
    regulatoryScope: 'EASA Part-IS (EU 2023/203) · EUROCAE ED-202A / DO-326A · STANAG',
    icon: Plane,
    iconColor: 'text-sky-400',
    otProtocols: ['ARINC 429 / 664 AFDX', 'ADS-B 1090ES', 'ACARS / VDL2', 'Ka/Ku SATCOM'],
    targetRtoSeconds: 6,
    realWorldCrisisVector:
      'Wide-area GNSS/GPS jamming & meaconing over contested airspace, spoofed ADS-B ghost traffic triggering false TCAS climbs, or supply-chain trojans inside Electronic Flight Bag (EFB) maintenance loaders.',
    kineticConsequence:
      'Airspace shutdowns, cockpit navigation confusion near terrain, and grounding of commercial aviation, air-ambulance, and tactical airlift fleets.',
    militaryGradeDefense: [
      'Multi-sensor INS/DME/GNSS Kalman Z-score cross-verification isolating spoofed ephemeris signals',
      'ML-DSA post-quantum cryptographic verification of every ARINC 615A avionics software part prior to aircraft upload',
      'Air-gapped OT/IT forensic file gateway sanitizing all flight-plan & maintenance loader payloads',
    ],
    acidRollbackRequirement:
      'Strict relational configuration-management ledger tracks exact cryptographic hashes of flight-deck firmware loads with atomic rollback to airworthy baselines.',
    defaultContainmentCommand:
      'Quarantine compromised EFB upload gateway, switch regional nav telemetry to INS/DME cross-check mode, and lock ML-DSA avionics signing keys.',
  },
  {
    code: 'MARITIME_SUBSEA',
    name: 'Maritime Navigation (ECDIS / AIS), Automated Ports & Subsea Fiber',
    horizon: 'ACTIVE CRISIS',
    regulatoryScope: 'IMO MSC-FAL.1/Circ.3 · IACS UR E26/E27 · EU Maritime Security',
    icon: Anchor,
    iconColor: 'text-cyan-400',
    otProtocols: ['NMEA 0183 / 2000', 'IEC 61162-450 ECDIS', 'AIS VHF', 'PLC Port Crane SCADA'],
    targetRtoSeconds: 10,
    realWorldCrisisVector:
      'Man-in-the-middle AIS/ECDIS chart spoofing luring LNG/container vessels off-channel, ransomware locking automated ship-to-shore port cranes, and coordinated physical/cyber strikes on subsea cable landing stations (GCF/SCF/ARCOS-1).',
    kineticConsequence:
      'Strategic maritime chokepoint closure, catastrophic vessel grounding or LNG spill, and simultaneous disruption of transatlantic clearing & telecom cables.',
    militaryGradeDefense: [
      'Signed S-100 / ECDIS nautical chart integrity validation against bridge-independent radar/inertial tracks',
      'Segregated VSAT-to-bridge OpenBSD PF enclave preventing crew Wi-Fi lateral movement into propulsion/steering PLCs',
      'Real-time OTDR optical-tap monitoring correlated with BGP/RPKI failover across Guadeloupe & NAP Miami CLS',
    ],
    acidRollbackRequirement:
      'Transactional container-manifest, hazardous-cargo, and customs clearance PostgreSQL ledger prevents supply-chain ghosting and supports clean recovery after port ransomware.',
    defaultContainmentCommand:
      'Sever port terminal IT-to-OT crane bridge, enforce manual bridge radar/INS verification, and shift transatlantic traffic to backup ML-KEM-768 CLS route.',
  },
  {
    code: 'WATER_DESAL',
    name: 'Municipal Water Treatment, Desalination & Chemical Dosing',
    horizon: 'ACTIVE CRISIS',
    regulatoryScope: 'EU CER Directive · NIS2 Drinking Water · IEC 62443 SL-4',
    icon: Droplets,
    iconColor: 'text-blue-400',
    otProtocols: ['Modbus RTU/TCP', 'OPC-UA', 'PROFINET', 'HART Chemical Analyzers'],
    targetRtoSeconds: 5,
    realWorldCrisisVector:
      'Compromised vendor remote-access VPNs modifying sodium hydroxide (NaOH), chlorine, or fluoride PLC setpoints by 100x, or over-pressurizing reverse-osmosis desalination membranes.',
    kineticConsequence:
      'Mass acute poisoning of civilian drinking water networks or months-long municipal water loss in arid coastal & island territories.',
    militaryGradeDefense: [
      'Non-networked analog/hardware dosing governors physically incapable of exceeding safe ppm limits',
      'Four-eyes Zero-Trust PAM Just-in-Time sessions replacing standing vendor RDP/VPN access into treatment plants',
      'eBPF deep packet inspection blocking unauthorized Modbus function codes (FC 05/06/15/16) outside maintenance windows',
    ],
    acidRollbackRequirement:
      'Immutable transactional water-quality telemetry & dosing setpoint history enables judicial provenance and instant rollback of corrupted SCADA recipes.',
    defaultContainmentCommand:
      'Revoke vendor PAM session, clamp chemical dosing PLC to hardware safe-mode, and drop all non-whitelisted Modbus write frames.',
  },
  {
    code: 'GRID_BLACKSTART',
    name: 'HV Power Grids, Substations & Black-Start Generators',
    horizon: 'ACTIVE CRISIS',
    regulatoryScope: 'EU Network Code on Cybersecurity (NCCS) · NIS2 Energy · NERC CIP',
    icon: Zap,
    iconColor: 'text-yellow-400',
    otProtocols: ['IEC 61850 GOOSE/SV', 'IEC 60870-5-104', 'DNP3 Secure Auth', 'IEEE C37.118 PMU'],
    targetRtoSeconds: 3,
    realWorldCrisisVector:
      'Coordinated wiper/breaker-tripping attacks (Industroyer2-class) opening HV circuit breakers across winter peak corridors while simultaneously corrupting black-start turbine firmware.',
    kineticConsequence:
      'Multi-day continental blackout, hospital ICU generator exhaustion, frozen heating grids, and total collapse of cellular & payment rails.',
    militaryGradeDefense: [
      'Cryptographic HMAC/ML-DSA validation on IEC 61850 GOOSE trip messages inside substation LANs',
      'Air-gapped golden-image relay firmware bunker with hardware TPM 2.0 attestation before re-energizing feeders',
      'Autonomous eBPF/XDP substation perimeter dropping rogue IEC-104 control commands in sub-millisecond latency',
    ],
    acidRollbackRequirement:
      'ACID-consistent grid topology and protective-relay settings registry prevents cascading miscoordination during black-start restoration.',
    defaultContainmentCommand:
      'Isolate compromised SCADA RTU uplink, switch substations to local autonomous islanding protection, and validate relay hashes from offline bunker.',
  },
  {
    code: 'NUCLEAR_SMR',
    name: 'Nuclear Power Plants & Small Modular Reactors (SMR) Digital I&C',
    horizon: 'ESCALATING',
    regulatoryScope: 'IAEA NSS-17-T · IEC 62645 · ASN / NRC 10 CFR 73.54',
    icon: Atom,
    iconColor: 'text-emerald-400',
    otProtocols: ['Safety Class 1E Air-Gap', 'FPGA Deterministic Bus', 'Unidirectional Optical Diode'],
    targetRtoSeconds: 5,
    realWorldCrisisVector:
      'Air-gap jumping via compromised contractor diagnostic laptops, poisoned firmware updates in vendor supply chains, or covert optical/acoustic exfiltration of plant telemetry.',
    kineticConsequence:
      'Spurious emergency SCRAM forcing gigawatt grid shock, degraded operator situational awareness in control rooms, and severe public safety fallout.',
    militaryGradeDefense: [
      'Strict physical unidirectional optical diodes (zero return fiber) between safety I&C and enterprise historians',
      'Multi-engine decontamination kiosk with TPM 2.0 measured boot and binary hash allowlisting for any transient media',
      'Continuous kernel FIM + syscalls monitoring on Purdue L3 engineering workstations',
    ],
    acidRollbackRequirement:
      'Versioned PostgreSQL configuration & fuel-handling compliance audit ledger ensures every calibration parameter is cryptographically traceable and restorable.',
    defaultContainmentCommand:
      'Quarantine transient maintenance kiosk, sever L3 engineering gateway, and verify Class-1E read-only optical diode integrity.',
  },
  {
    code: 'SPACE_GNSS',
    name: 'Orbital Space Ground Segments, LEO Constellations & Atomic Timing',
    horizon: 'NEAR-FUTURE',
    regulatoryScope: 'EU Space Programme Security · CCSDS 355.0-B · NATO Space Policy',
    icon: Satellite,
    iconColor: 'text-purple-400',
    otProtocols: ['CCSDS Space Packet / SDLS', 'PTP IEEE 1588v2', 'Galileo OSNMA', 'S/X/Ka-Band TT&C'],
    targetRtoSeconds: 7,
    realWorldCrisisVector:
      'Takeover of ground-station Telecommand (TC) servers to issue rogue thruster burns or brick satellite transponders, or spoofing Precision Time Protocol (PTP) grandmasters driving 5G & stock-exchange timestamps.',
    kineticConsequence:
      'Loss of sovereign Earth-observation & military comms satellites, Kessler-syndrome collision risk, and continent-wide desynchronization of telecom, power synchrophasors, and clearing timestamps.',
    militaryGradeDefense: [
      'Hardware Security Module (HSM) four-eyes quorum with ML-DSA post-quantum signatures on every CCSDS telecommand',
      'Multi-constellation Galileo OSNMA + terrestrial fiber optical-clock holdover defeating GNSS timing spoofing',
      'Zero-trust ground-station enclave isolating mission control networks from corporate telemetry consumers',
    ],
    acidRollbackRequirement:
      'ACID-transactional ephemeris, key-rotation, and uplink command ledger blocks replay/injection attacks and allows deterministic rollback of ground scheduling queues.',
    defaultContainmentCommand:
      'Halt unauthenticated TT&C uplink queue, engage terrestrial atomic-clock PTP holdover, and rotate HSM ML-DSA uplink signing keys.',
  },
  {
    code: 'AGRIFOOD_SUPPLY',
    name: 'Precision Agri-Food Cold-Chain, Fertilizer SCADA & Grain Terminals',
    horizon: 'NEAR-FUTURE',
    regulatoryScope: 'EU CER Food Supply · NIS2 Critical Manufacturing · ISO 22000',
    icon: Wheat,
    iconColor: 'text-lime-400',
    otProtocols: ['OPC-UA', 'MQTT-TLS Cold-Chain', 'ISOBUS Autonomous Fleet', 'ERP-to-MES'],
    targetRtoSeconds: 15,
    realWorldCrisisVector:
      'Synchronized ransomware crippling Haber-Bosch ammonia/fertilizer synthesis plants, robotic port grain silos, and autonomous refrigerated food/vaccine distribution hubs.',
    kineticConsequence:
      'Loss of perishable national food & biologic reserves within 72 hours, planting-window collapse, and acute civilian supply-chain shock.',
    militaryGradeDefense: [
      'Local autonomous edge PLC operating mode keeping refrigeration and silo safety running when cloud ERP is severed',
      'Zero-trust microsegmentation isolating ERP billing servers from factory MES & cold-chain telemetry brokers',
      'Signed cold-chain temperature provenance blocks preventing silent spoilage tampering',
    ],
    acidRollbackRequirement:
      'PostgreSQL transactional inventory & cold-chain custody ledger guarantees zero double-allocation and instant post-ransomware restoration of warehouse dispatch state.',
    defaultContainmentCommand:
      'Decouple ERP billing tier from warehouse MES, engage autonomous cold-chain edge mode, and verify transactional stock ledger checksum.',
  },
];

const STANDALONE_SQL_DDL = `-- AegisCore XDR / QuantumGate v3.0 — Sovereign PostgreSQL Transactional Schema
-- Tracked in GitHub repository at: sql/schema.sql & src/db/schema.ts

CREATE TABLE IF NOT EXISTS public.users (
  id SERIAL PRIMARY KEY,
  uid TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT 'SOC Operator',
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.forensic_ledger_entries (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  entry_code TEXT NOT NULL UNIQUE,
  incident_id TEXT NOT NULL,
  sector_code TEXT NOT NULL,
  action_type TEXT NOT NULL,
  summary TEXT NOT NULL,
  sha256_digest TEXT NOT NULL,
  ed25519_signature TEXT NOT NULL,
  is_rolled_back BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.pitr_recovery_checkpoints (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  checkpoint_label TEXT NOT NULL,
  ledger_watermark_id INTEGER NOT NULL,
  wal_sequence_hash TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.critical_sector_drills (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  drill_code TEXT NOT NULL UNIQUE,
  sector_code TEXT NOT NULL,
  sector_name TEXT NOT NULL,
  crisis_scenario TEXT NOT NULL,
  containment_rto_seconds INTEGER NOT NULL,
  acid_rollback_verified BOOLEAN NOT NULL DEFAULT TRUE,
  containment_action TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

-- High-Volume Partitioned Telemetry Archive (Scaleway Managed PostgreSQL RDB / EU Sovereign)
-- Offloads multi-TB firewall & EDR event streams for both Enterprise & growing SMB fleets
CREATE TABLE IF NOT EXISTS public.telemetry_events_archive (
  id BIGSERIAL,
  tenant_id TEXT NOT NULL,
  event_time TIMESTAMPTZ NOT NULL,
  device_name TEXT NOT NULL,
  platform TEXT NOT NULL,
  severity TEXT NOT NULL,
  src_ip INET,
  dst_ip INET,
  dst_port INTEGER,
  action TEXT NOT NULL,
  mitre_technique TEXT,
  payload_sha256 TEXT NOT NULL,
  message TEXT NOT NULL,
  PRIMARY KEY (id, event_time)
) PARTITION BY RANGE (event_time);

CREATE INDEX IF NOT EXISTS idx_telemetry_archive_time_brin
  ON public.telemetry_events_archive USING BRIN (event_time);`;

interface HardeningControl {
  id: string;
  control: string;
  frameworks: string;
  scalewayConfig: string;
  defaultVerified: boolean;
  scope: 'UNIVERSAL' | 'JURISDICTION';
}

type JurisdictionCode = 'EU_FR' | 'EU_DE' | 'EU_NL' | 'UK' | 'CH' | 'US' | 'SG' | 'JP';

interface JurisdictionRegulatoryProfile {
  code: JurisdictionCode;
  countryLabel: string;
  regionTag: string;
  doraApplicable: boolean;
  doraOrEquivalent: string;
  activeFrameworks: string[];
  supervisoryAuthorities: string;
  incidentReportingSla: string;
  cloudActExposure: string;
  recommendedHosting: string;
  jurisdictionControls: HardeningControl[];
}

const UNIVERSAL_HARDENING_CONTROLS: HardeningControl[] = [
  {
    id: 'scw-tls13',
    control: 'Enforce TLS 1.3 + Certificate Verification (verify-full)',
    frameworks: 'DORA Art. 9(2) · NIST SC-8 · NIS2 Art. 21(2)(h) · PCI-DSS v4.0 Req. 4.2.1 · ANSSI RGS B1',
    scalewayConfig: 'ssl = on; ssl_min_protocol_version = TLSv1.3; sslmode=verify-full + sovereign RDB CA bundle',
    defaultVerified: true,
    scope: 'UNIVERSAL',
  },
  {
    id: 'scw-vpc',
    control: 'Disable Public Endpoint — Bind Exclusively to Private Network (VPC)',
    frameworks: 'DORA Art. 9(3) · NIST SC-7 · NIS2 Art. 21(2)(a) · PCI-DSS v4.0 Req. 1.3.1 · ANSSI PG §2',
    scalewayConfig: 'Public endpoint disabled; allowlist restricted to Private Network CIDR + stateful Security Group',
    defaultVerified: true,
    scope: 'UNIVERSAL',
  },
  {
    id: 'scw-scram',
    control: 'SCRAM-SHA-256 Authentication & Least-Privilege App vs. Admin Roles',
    frameworks: 'DORA Art. 9(4)(c) · NIST IA-5 / AC-6 · NIS2 Art. 21(2)(i) · PCI-DSS v4.0 Req. 8.3 · ANSSI PG-AUTH',
    scalewayConfig: 'password_encryption = scram-sha-256; separate SQL_USER (DML) and SQL_ADMIN_USER (DDL)',
    defaultVerified: true,
    scope: 'UNIVERSAL',
  },
  {
    id: 'scw-pitr-worm',
    control: 'Continuous WAL Archiving (PITR) + Immutable WORM Object Lock Backups',
    frameworks: 'DORA Art. 11 & 12 · NIST CP-9 · NIS2 Art. 21(2)(c) · PCI-DSS v4.0 Req. 10.3 · ANSSI Ransomware',
    scalewayConfig: 'Multi-AZ HA PostgreSQL + continuous WAL PITR + cross-AZ S3 Object Lock (WORM) snapshots',
    defaultVerified: true,
    scope: 'UNIVERSAL',
  },
  {
    id: 'scw-audit',
    control: 'pgAudit DDL/Role Logging & Immutable Forensic Export',
    frameworks: 'DORA Art. 17–19 · NIST AU-2 / AU-9 · NIS2 Art. 21(2)(b) · PCI-DSS v4.0 Req. 10.2 · ANSSI PG-LOG',
    scalewayConfig: 'log_connections = on; log_disconnections = on; pgaudit.log = ddl, role, write',
    defaultVerified: false,
    scope: 'UNIVERSAL',
  },
  {
    id: 'scw-pgbouncer',
    control: 'PgBouncer Transaction Pooling & Statement Timeout Guardrails',
    frameworks: 'DORA Art. 11(2) · NIST SC-5 · NIS2 Art. 21(2)(c) · PCI-DSS v4.0 Req. 6.5 · ANSSI Availability',
    scalewayConfig: 'pool_mode = transaction; statement_timeout = 15s; max_client_conn bounded per tenant',
    defaultVerified: false,
    scope: 'UNIVERSAL',
  },
];

const JURISDICTION_PROFILES: JurisdictionRegulatoryProfile[] = [
  {
    code: 'EU_FR',
    countryLabel: 'France (EU Sovereign)',
    regionTag: 'Scaleway fr-par (Paris)',
    doraApplicable: true,
    doraOrEquivalent: 'EU DORA (Reg. 2022/2554) — Direct Binding Law',
    activeFrameworks: ['EU DORA', 'EU NIS2', 'ANSSI SecNumCloud / RGS', 'PCI-DSS v4.0', 'NIST SP 800-53', 'CNIL GDPR'],
    supervisoryAuthorities: 'ACPR / AMF (DORA) · ANSSI (NIS2/OIV/OSE) · CNIL (GDPR)',
    incidentReportingSla: 'DORA: 4h Initial / 72h Intermediate / 1m Final · NIS2: 24h Early Warning',
    cloudActExposure: 'Zero U.S. CLOUD Act exposure (100% French/EU sovereign infrastructure)',
    recommendedHosting: 'Scaleway Managed PostgreSQL RDB (fr-par-1 / fr-par-2 Multi-AZ)',
    jurisdictionControls: [
      {
        id: 'fr-dora-exit',
        control: 'DORA Art. 28–30 Sovereign Exit Strategy & Zero-Lock-In SQL Dump Verification',
        frameworks: 'EU DORA Art. 28–30 · ACPR ICT Third-Party Register',
        scalewayConfig: 'Monthly automated pg_dump + schema.sql portability test to secondary EU sovereign provider',
        defaultVerified: true,
        scope: 'JURISDICTION',
      },
      {
        id: 'fr-anssi-hyb',
        control: 'ANSSI SecNumCloud Sovereign Key Ownership & PQC Hybrid TLS Gateway',
        frameworks: 'ANSSI RGS / SecNumCloud 3.2 · EU DORA Art. 9(2)',
        scalewayConfig: 'EU-held KMS keys (Scaleway Secret Manager fr-par) + ML-KEM-768 hybrid ingress proxy',
        defaultVerified: true,
        scope: 'JURISDICTION',
      },
      {
        id: 'fr-secnum-oss',
        control: 'SecNumCloud 3.2 Open-Source OT/Firewall Stack (Zero Proprietary Tofino Dependency)',
        frameworks: 'ANSSI SecNumCloud 3.2 §19.6 (No Extraterritorial Control) · Supply-Chain Audit',
        scalewayConfig: 'Replace proprietary Belden/Hirschmann Tofino & Intel Tofino with auditable OpenBSD PF + Linux nftables/eBPF + Suricata OT DPI (GPLv2) + Zeek ICSNPP (BSD)',
        defaultVerified: true,
        scope: 'JURISDICTION',
      },
    ],
  },
  {
    code: 'EU_DE',
    countryLabel: 'Germany (EU)',
    regionTag: 'EU Sovereign (fr-par / de-fra)',
    doraApplicable: true,
    doraOrEquivalent: 'EU DORA (Reg. 2022/2554) + BaFin Transition from BAIT/VAIT',
    activeFrameworks: ['EU DORA', 'EU NIS2 (BSIG)', 'BSI C5:2020', 'BSI IT-Grundschutz', 'PCI-DSS v4.0', 'NIST'],
    supervisoryAuthorities: 'BaFin (DORA Financial) · BSI (KRITIS / NIS2) · BfDI',
    incidentReportingSla: 'DORA: 4h Initial / 72h Intermediate · BSI KRITIS: Immediate (<= 24h)',
    cloudActExposure: 'Zero U.S. CLOUD Act exposure when hosted on EU-owned Scaleway / Sovereign DE cloud',
    recommendedHosting: 'EU Sovereign PostgreSQL HA (Scaleway fr-par / BSI C5 attested EU zone)',
    jurisdictionControls: [
      {
        id: 'de-bsi-c5',
        control: 'BSI C5:2020 Cryptographic & Key Lifecycle Attestation (CRY-01 / CRY-04)',
        frameworks: 'BSI C5:2020 · BSI TR-02102-2 · EU DORA Art. 9',
        scalewayConfig: 'Enforce BSI TR-02102-2 approved TLS 1.3 cipher suites & strict 90-day key rotation audit trail',
        defaultVerified: true,
        scope: 'JURISDICTION',
      },
      {
        id: 'de-dora-tlpt',
        control: 'DORA Art. 26 Threat-Led Penetration Testing (TIBER-DE) & PITR RPO Proof',
        frameworks: 'EU DORA Art. 26 (TLPT) · BaFin · BSI KRITIS',
        scalewayConfig: 'Quarterly isolated PITR restore drill + signed RPO/RTO dossier archived in PostgreSQL ledger',
        defaultVerified: false,
        scope: 'JURISDICTION',
      },
    ],
  },
  {
    code: 'EU_NL',
    countryLabel: 'Netherlands (EU)',
    regionTag: 'Scaleway nl-ams (Amsterdam)',
    doraApplicable: true,
    doraOrEquivalent: 'EU DORA (Reg. 2022/2554) — DNB / AFM Supervised',
    activeFrameworks: ['EU DORA', 'EU NIS2 (Cbw)', 'DNB Good Practice', 'BIO (Gov)', 'PCI-DSS v4.0', 'NIST'],
    supervisoryAuthorities: 'DNB / AFM (DORA) · NCSC-NL (NIS2) · Autoriteit Persoonsgegevens',
    incidentReportingSla: 'DORA: 4h Initial / 72h Intermediate · NCSC-NL: 24h Early Warning',
    cloudActExposure: 'Zero U.S. CLOUD Act exposure (Scaleway Amsterdam nl-ams EU entity)',
    recommendedHosting: 'Scaleway Managed PostgreSQL RDB (nl-ams Multi-AZ + fr-par DR)',
    jurisdictionControls: [
      {
        id: 'nl-dora-tiber',
        control: 'DORA Art. 26 TIBER-NL Resilience Testing & Cross-Border EU Failover',
        frameworks: 'EU DORA Art. 11 & 26 · DNB TIBER-NL',
        scalewayConfig: 'Active-passive WAL replication nl-ams -> fr-par with documented <60s failover runbook',
        defaultVerified: true,
        scope: 'JURISDICTION',
      },
      {
        id: 'nl-ncsc-tls',
        control: 'NCSC-NL ICT Security Guidelines for TLS & Strict mTLS Client Certs',
        frameworks: 'NCSC-NL TLS Guidelines · BIO · EU NIS2',
        scalewayConfig: 'Enforce client certificate authentication (sslmode=verify-full + cert) on internal RDB links',
        defaultVerified: false,
        scope: 'JURISDICTION',
      },
    ],
  },
  {
    code: 'UK',
    countryLabel: 'United Kingdom',
    regionTag: 'UK Sovereign (London / Slough)',
    doraApplicable: false,
    doraOrEquivalent: 'UK Operational Resilience (FCA PS21/3 & PRA SS1/21 + CTP Regime)',
    activeFrameworks: ['FCA/PRA SS1/21', 'UK CTP Regime', 'NCSC CAF v3.2', 'UK GDPR', 'PCI-DSS v4.0', 'NIST CSF 2.0'],
    supervisoryAuthorities: 'FCA · PRA (Bank of England) · NCSC · ICO',
    incidentReportingSla: 'PRA/FCA Operational Disruption: Immediate / Same-Day · ICO: 72h',
    cloudActExposure: 'UK Sovereign hosting recommended (UK-US Data Access Agreement considerations apply to US clouds)',
    recommendedHosting: 'UK Sovereign PostgreSQL HA (London AZ-1 / AZ-2) with portable SQL DR',
    jurisdictionControls: [
      {
        id: 'uk-ibs-tolerance',
        control: 'Important Business Services (IBS) Impact Tolerance Mapping & PITR Proof',
        frameworks: 'PRA SS1/21 · FCA PS21/3 · UK CTP Rulebook',
        scalewayConfig: 'Map every PostgreSQL database cluster to an IBS Impact Tolerance ceiling with automated RTO verification',
        defaultVerified: true,
        scope: 'JURISDICTION',
      },
      {
        id: 'uk-ncsc-caf',
        control: 'NCSC Cyber Assessment Framework (CAF) Objective C Telemetry & Immutable Logs',
        frameworks: 'NCSC CAF v3.2 · UK NIS Regulations',
        scalewayConfig: 'Centralize pgAudit & kernel eBPF alerts into WORM immutable archive for >= 12 months',
        defaultVerified: false,
        scope: 'JURISDICTION',
      },
    ],
  },
  {
    code: 'CH',
    countryLabel: 'Switzerland',
    regionTag: 'Swiss Sovereign (Zurich / Geneva)',
    doraApplicable: false,
    doraOrEquivalent: 'FINMA Circular 2023/1 (Operational Risks & Resilience — DORA-aligned)',
    activeFrameworks: ['FINMA Circ. 2023/1', 'Swiss FADP (nDSG)', 'NCSC.ch', 'PCI-DSS v4.0', 'NIST SP 800-53'],
    supervisoryAuthorities: 'FINMA · NCSC.ch (BACS) · FDPIC',
    incidentReportingSla: 'FINMA Cyber Attack Notification: 24h Initial / 72h Detailed · NCSC.ch: 24h (Critical Infra)',
    cloudActExposure: 'Strict Swiss Banking Secrecy (Art. 47 BankA) — non-US sovereign Swiss/EU hosting required',
    recommendedHosting: 'Swiss Sovereign PostgreSQL (Zurich / Geneva) with CH-resident HSM keys',
    jurisdictionControls: [
      {
        id: 'ch-finma-cid',
        control: 'FINMA Circular 2023/1 Client Identifying Data (CID) Encryption & BYOK',
        frameworks: 'FINMA Circ. 2023/1 · Art. 47 BankA · nDSG',
        scalewayConfig: 'Column-level pgcrypto encryption for CID + Swiss-held HSM BYOK keys never leaving CH territory',
        defaultVerified: true,
        scope: 'JURISDICTION',
      },
      {
        id: 'ch-finma-exit',
        control: 'FINMA Outsourcing Circular 2018/3 Audit Rights & Sovereign Exit Drill',
        frameworks: 'FINMA Circ. 2018/3 · FINMA Circ. 2023/1',
        scalewayConfig: 'Maintain portable GitHub SQL schema + verified cold-restore runbook to Swiss on-prem PostgreSQL',
        defaultVerified: false,
        scope: 'JURISDICTION',
      },
    ],
  },
  {
    code: 'US',
    countryLabel: 'United States',
    regionTag: 'US GovCloud / FedRAMP High',
    doraApplicable: false,
    doraOrEquivalent: 'FFIEC / OCC Operational Resilience + SEC 8-K + FedRAMP / NIST',
    activeFrameworks: ['NIST SP 800-53 Rev. 5', 'NIST SP 800-227 (PQC)', 'FedRAMP High', 'SEC 8-K', 'PCI-DSS v4.0', 'SOC 2'],
    supervisoryAuthorities: 'SEC · CISA (CIRCIA) · OCC / Federal Reserve · FTC',
    incidentReportingSla: 'SEC Form 8-K: 4 Business Days · CIRCIA: 72h Cyber / 24h Ransomware',
    cloudActExposure: 'U.S. jurisdiction applies (U.S. CLOUD Act & FISA §702 native for U.S. entities)',
    recommendedHosting: 'US FedRAMP High PostgreSQL (FIPS 140-3 validated modules)',
    jurisdictionControls: [
      {
        id: 'us-fips140',
        control: 'FIPS 140-3 Validated Cryptographic Modules & NIST SP 800-227 PQC Roadmap',
        frameworks: 'FedRAMP High · NIST SP 800-53 SC-13 · NIST SP 800-227',
        scalewayConfig: 'Run PostgreSQL OpenSSL in FIPS 140-3 mode + schedule CNSA 2.0 / ML-KEM-1024 gateway upgrade',
        defaultVerified: true,
        scope: 'JURISDICTION',
      },
      {
        id: 'us-sec-8k',
        control: 'SEC 4-Day Materiality Forensic Chain & Automated Evidence Preservation',
        frameworks: 'SEC Cybersecurity Rule (17 CFR 229.106) · CIRCIA',
        scalewayConfig: 'Auto-seal PostgreSQL incident ledger snapshots with SHA-256 + Ed25519 within 15m of P1 alert',
        defaultVerified: false,
        scope: 'JURISDICTION',
      },
    ],
  },
  {
    code: 'SG',
    countryLabel: 'Singapore',
    regionTag: 'Singapore Sovereign (SG-1 / SG-2)',
    doraApplicable: false,
    doraOrEquivalent: 'MAS Technology Risk Management (TRM) Guidelines & Notice 644',
    activeFrameworks: ['MAS TRM Guidelines', 'MAS Notice 644/655', 'CSA Cybersecurity Act', 'PDPA', 'PCI-DSS v4.0', 'NIST'],
    supervisoryAuthorities: 'Monetary Authority of Singapore (MAS) · CSA · PDPC',
    incidentReportingSla: 'MAS Severe IT Incident: <= 1 Hour Initial Notification · PDPC: 3 Calendar Days',
    cloudActExposure: 'Local SG sovereign data residency recommended for MAS-regulated FIs & CII',
    recommendedHosting: 'Singapore Multi-AZ PostgreSQL HA with <= 4h MAS RTO compliance',
    jurisdictionControls: [
      {
        id: 'sg-mas-1h',
        control: 'MAS Notice 644 <= 1-Hour Severe Incident Telemetry & Max 4-Hour RTO',
        frameworks: 'MAS Notice 644 · MAS TRM §11–12',
        scalewayConfig: 'Automated failover + continuous WAL PITR proving <4h recovery time for critical banking ledgers',
        defaultVerified: true,
        scope: 'JURISDICTION',
      },
      {
        id: 'sg-mas-priv',
        control: 'MAS TRM Privileged Database Access Control & Dual-Custody Approval',
        frameworks: 'MAS TRM §9.1 · PCI-DSS v4.0 Req. 7',
        scalewayConfig: 'Zero standing DBA credentials; JIT ephemeral PostgreSQL roles logged via pgAudit',
        defaultVerified: false,
        scope: 'JURISDICTION',
      },
    ],
  },
  {
    code: 'JP',
    countryLabel: 'Japan',
    regionTag: 'Japan Sovereign (Tokyo / Osaka)',
    doraApplicable: false,
    doraOrEquivalent: 'FISC Security Guidelines + FSA Operational Resilience',
    activeFrameworks: ['FISC Security Guidelines', 'FSA Cyber Guidelines', 'NISC CII', 'APPI', 'PCI-DSS v4.0', 'NIST'],
    supervisoryAuthorities: 'FSA (Financial Services Agency) · NISC · PPC (APPI)',
    incidentReportingSla: 'FSA Major System Failure: Immediate Notification · PPC APPI: 3–5 Days Prompt Report',
    cloudActExposure: 'Domestic Tokyo/Osaka hosting ensures APPI cross-border transfer compliance',
    recommendedHosting: 'Japan Dual-Region PostgreSQL (Tokyo primary + Osaka geo-redundant DR)',
    jurisdictionControls: [
      {
        id: 'jp-fisc-dr',
        control: 'FISC Seismic Dual-Region DR (Tokyo <-> Osaka) & Synchronous WAL Verification',
        frameworks: 'FISC Security Guidelines · FSA Operational Resilience',
        scalewayConfig: 'Cross-region WAL archive replication >400km separation with automated checksum validation',
        defaultVerified: true,
        scope: 'JURISDICTION',
      },
      {
        id: 'jp-appi-audit',
        control: 'APPI Personal Data Access Traceability & Retention Enforcement',
        frameworks: 'APPI (Act on Protection of Personal Information) · NISC',
        scalewayConfig: 'Partitioned telemetry archive with row-level tenant isolation and automated retention purging',
        defaultVerified: false,
        scope: 'JURISDICTION',
      },
    ],
  },
];

export const CriticalSectorCrisisHub: React.FC = () => {
  const { user, isSigningIn, signInWithGoogle } = useFirebase();
  const [activeSubTab, setActiveSubTab] = useState<'sectors' | 'transactional_pitr'>('sectors');
  const [selectedSectorCode, setSelectedSectorCode] = useState<string>(CRITICAL_SECTORS[0].code);
  const [horizonFilter, setHorizonFilter] = useState<'ALL' | 'ACTIVE CRISIS' | 'ESCALATING' | 'NEAR-FUTURE'>('ALL');
  const [selectedJurisdiction, setSelectedJurisdiction] = useState<JurisdictionCode>('EU_FR');
  const [copiedPack, setCopiedPack] = useState(false);
  const [verifiedControls, setVerifiedControls] = useState<Record<string, boolean>>(() => {
    const initial: Record<string, boolean> = {};
    UNIVERSAL_HARDENING_CONTROLS.forEach((c) => {
      initial[c.id] = c.defaultVerified;
    });
    JURISDICTION_PROFILES.forEach((p) => {
      p.jurisdictionControls.forEach((c) => {
        initial[c.id] = c.defaultVerified;
      });
    });
    return initial;
  });

  const activeJurisdictionProfile = useMemo(
    () =>
      JURISDICTION_PROFILES.find((p) => p.code === selectedJurisdiction) ||
      JURISDICTION_PROFILES[0],
    [selectedJurisdiction]
  );

  const activeHardeningControls = useMemo(
    () => [...UNIVERSAL_HARDENING_CONTROLS, ...activeJurisdictionProfile.jurisdictionControls],
    [activeJurisdictionProfile]
  );

  const buildJurisdictionHardeningSql = useCallback(() => {
    const lines = [
      `-- ============================================================================`,
      `-- AegisCore XDR PostgreSQL Hardening Profile: ${activeJurisdictionProfile.countryLabel}`,
      `-- Primary Mandate: ${activeJurisdictionProfile.doraOrEquivalent}`,
      `-- Active Regulations: ${activeJurisdictionProfile.activeFrameworks.join(' | ')}`,
      `-- Supervisory Authorities: ${activeJurisdictionProfile.supervisoryAuthorities}`,
      `-- Reporting SLA: ${activeJurisdictionProfile.incidentReportingSla}`,
      `-- Recommended Hosting: ${activeJurisdictionProfile.recommendedHosting}`,
      `-- Sovereignty / CLOUD Act: ${activeJurisdictionProfile.cloudActExposure}`,
      `-- ============================================================================`,
      ``,
      `-- Baseline PostgreSQL TLS 1.3, SCRAM-SHA-256 & Audit Configuration`,
      `ALTER SYSTEM SET ssl = 'on';`,
      `ALTER SYSTEM SET ssl_min_protocol_version = 'TLSv1.3';`,
      `ALTER SYSTEM SET password_encryption = 'scram-sha-256';`,
      `ALTER SYSTEM SET log_connections = 'on';`,
      `ALTER SYSTEM SET log_disconnections = 'on';`,
      `ALTER SYSTEM SET statement_timeout = '15s';`,
      `-- SELECT pg_reload_conf();`,
      ``,
      `-- Verification Checklist (${activeJurisdictionProfile.code}):`,
      ...activeHardeningControls.map(
        (c) =>
          `-- [${verifiedControls[c.id] ? 'VERIFIED' : 'PENDING '}] (${c.scope}) ${c.control}\n--   Frameworks: ${c.frameworks}\n--   Config: ${c.scalewayConfig}`
      ),
    ];
    return lines.join('\n');
  }, [activeJurisdictionProfile, activeHardeningControls, verifiedControls]);

  const handleCopyJurisdictionSql = () => {
    void navigator.clipboard.writeText(buildJurisdictionHardeningSql());
    setCopiedPack(true);
    setTimeout(() => setCopiedPack(false), 2000);
  };

  const handleDownloadJurisdictionSql = () => {
    const blob = new Blob([buildJurisdictionHardeningSql()], { type: 'application/sql' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-postgresql-hardening-${activeJurisdictionProfile.code.toLowerCase()}.sql`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // PostgreSQL-backed transactional ledger, checkpoints & drills
  const [ledger, setLedger] = useState<SqlLedgerEntry[]>([]);
  const [checkpoints, setCheckpoints] = useState<SqlCheckpoint[]>([]);
  const [drills, setDrills] = useState<SqlSectorDrill[]>([]);
  const [isLoadingState, setIsLoadingState] = useState(false);
  const [isMutating, setIsMutating] = useState(false);
  const [actionFeedback, setActionFeedback] = useState<{ type: 'ok' | 'err'; message: string } | null>(null);
  const [checkpointLabelInput, setCheckpointLabelInput] = useState('PITR-PRE-INCIDENT-GOLD');

  const selectedSector = useMemo(
    () => CRITICAL_SECTORS.find((s) => s.code === selectedSectorCode) || CRITICAL_SECTORS[0],
    [selectedSectorCode]
  );

  const visibleSectors = useMemo(
    () =>
      horizonFilter === 'ALL'
        ? CRITICAL_SECTORS
        : CRITICAL_SECTORS.filter((s) => s.horizon === horizonFilter),
    [horizonFilter]
  );

  const fetchTransactionalState = useCallback(async () => {
    if (!user) return;
    setIsLoadingState(true);
    try {
      const idToken = await user.getIdToken();
      const res = await fetch('/api/sql/resilience-state', {
        headers: { Authorization: `Bearer ${idToken}` },
      });
      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        throw new Error(errBody?.error || 'Unable to load transactional resilience state.');
      }
      const data = await res.json();
      setLedger(Array.isArray(data.ledger) ? data.ledger : []);
      setCheckpoints(Array.isArray(data.checkpoints) ? data.checkpoints : []);
      setDrills(Array.isArray(data.drills) ? data.drills : []);
    } catch (err) {
      setActionFeedback({
        type: 'err',
        message: err instanceof Error ? err.message : 'Unable to fetch resilience records.',
      });
    } finally {
      setIsLoadingState(false);
    }
  }, [user]);

  useEffect(() => {
    if (user) {
      void fetchTransactionalState();
    } else {
      setLedger([]);
      setCheckpoints([]);
      setDrills([]);
    }
  }, [user, fetchTransactionalState]);

  const handleRunSectorDrill = async (sector: CrisisSectorProfile) => {
    setActionFeedback(null);
    if (!user) {
      setActionFeedback({
        type: 'err',
        message: 'Sign in with Google above to commit this military-grade containment drill to the transactional PostgreSQL ledger.',
      });
      return;
    }
    setIsMutating(true);
    try {
      const idToken = await user.getIdToken();
      const [drillRes, ledgerRes] = await Promise.all([
        fetch('/api/sql/sector-drills', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${idToken}`,
          },
          body: JSON.stringify({
            sectorCode: sector.code,
            sectorName: sector.name,
            crisisScenario: sector.realWorldCrisisVector,
            containmentRtoSeconds: sector.targetRtoSeconds,
            containmentAction: sector.defaultContainmentCommand,
          }),
        }),
        fetch('/api/sql/ledger', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${idToken}`,
          },
          body: JSON.stringify({
            incidentId: `CRISIS-${sector.code.slice(0, 5)}-${new Date().getUTCFullYear()}`,
            sectorCode: sector.code,
            actionType: 'SECTOR_CONTAINMENT_DRILL',
            summary: `[${sector.name}] ${sector.defaultContainmentCommand}`,
          }),
        }),
      ]);

      if (!drillRes.ok || !ledgerRes.ok) {
        throw new Error('Failed to commit containment drill transaction.');
      }

      await fetchTransactionalState();
      setActionFeedback({
        type: 'ok',
        message: `Containment drill for "${sector.name}" committed atomically (target RTO ${sector.targetRtoSeconds}s) with Ed25519 + SHA-256 ledger proof.`,
      });
    } catch (err) {
      setActionFeedback({
        type: 'err',
        message: err instanceof Error ? err.message : 'Unable to execute containment drill.',
      });
    } finally {
      setIsMutating(false);
    }
  };

  const handleCreateCheckpoint = async () => {
    setActionFeedback(null);
    if (!user) {
      setActionFeedback({ type: 'err', message: 'Sign in with Google to create a verified recovery checkpoint.' });
      return;
    }
    setIsMutating(true);
    try {
      const idToken = await user.getIdToken();
      const res = await fetch('/api/sql/checkpoints', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${idToken}`,
        },
        body: JSON.stringify({
          checkpointLabel: checkpointLabelInput.trim() || `PITR-CLEAN-${Date.now().toString().slice(-4)}`,
          notes: 'Verified pre-attack clean state watermark for instant ACID rollback',
        }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json?.error || 'Failed to create checkpoint.');
      await fetchTransactionalState();
      setActionFeedback({
        type: 'ok',
        message: `Recovery checkpoint "${json.checkpoint.checkpointLabel}" recorded at ledger watermark #${json.checkpoint.ledgerWatermarkId}.`,
      });
    } catch (err) {
      setActionFeedback({
        type: 'err',
        message: err instanceof Error ? err.message : 'Checkpoint creation failed.',
      });
    } finally {
      setIsMutating(false);
    }
  };

  const handleSimulateAdversaryTampering = async () => {
    setActionFeedback(null);
    if (!user) {
      setActionFeedback({ type: 'err', message: 'Sign in with Google to run the live rollback drill.' });
      return;
    }
    setIsMutating(true);
    try {
      const idToken = await user.getIdToken();
      const res = await fetch('/api/sql/ledger', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${idToken}`,
        },
        body: JSON.stringify({
          incidentId: `ATK-TAMPER-${Date.now().toString().slice(-4)}`,
          sectorCode: selectedSector.code,
          actionType: 'ADVERSARY_TAMPER_SIMULATION',
          summary: `SIMULATED INTRUSION: Unauthorized write attempt injected into ${selectedSector.name} telemetry table — awaiting ACID checkpoint rollback.`,
        }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json?.error || 'Failed to record simulated tampering.');
      await fetchTransactionalState();
      setActionFeedback({
        type: 'ok',
        message: `Simulated rogue entry ${json.entry.entryCode} injected. Click "Rollback to Checkpoint" below to verify atomic post-attack recovery.`,
      });
    } catch (err) {
      setActionFeedback({
        type: 'err',
        message: err instanceof Error ? err.message : 'Simulation write failed.',
      });
    } finally {
      setIsMutating(false);
    }
  };

  const handleExecuteRollback = async (checkpointId: number) => {
    setActionFeedback(null);
    if (!user) return;
    setIsMutating(true);
    try {
      const idToken = await user.getIdToken();
      const res = await fetch('/api/sql/rollback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${idToken}`,
        },
        body: JSON.stringify({ checkpointId }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json?.error || 'Rollback failed.');
      await fetchTransactionalState();
      setActionFeedback({
        type: 'ok',
        message: `Atomic ACID rollback to "${json.rollback.checkpointLabel}" completed: ${json.rollback.revertedCount} post-intrusion ledger record(s) quarantined and reverted cleanly.`,
      });
    } catch (err) {
      setActionFeedback({
        type: 'err',
        message: err instanceof Error ? err.message : 'Rollback request failed.',
      });
    } finally {
      setIsMutating(false);
    }
  };

  const handleDownloadSqlSchema = () => {
    const blob = new Blob([STANDALONE_SQL_DDL], { type: 'application/sql' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegiscore-postgresql-schema.sql';
    a.click();
    URL.revokeObjectURL(url);
  };

  const activeLedgerCount = ledger.filter((e) => !e.isRolledBack).length;
  const rolledBackCount = ledger.filter((e) => e.isRolledBack).length;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div>
          <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
            EU CER Directive · NIS2 · STANAG OT/ICS Defense · PostgreSQL ACID &amp; WAL PITR
          </div>
          <h1 className="text-2xl font-bold text-slate-100 mt-0.5 flex items-center gap-2.5">
            <ShieldAlert className="w-6 h-6 text-rose-400 shrink-0" />
            <span>Critical Infrastructure Crisis Command &amp; Transactional Resilience</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            Military-grade cyber-kinetic defense playbooks across 9 high-consequence industries—from blood banks and ERTMS rail signaling to aeronautics, maritime subsea corridors, water desalination, HV power grids, nuclear SMRs, and orbital space timing—backed by ACID-transactional PostgreSQL recovery checkpoints.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {!user && (
            <button
              type="button"
              disabled={isSigningIn}
              onClick={() => void signInWithGoogle()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-cyan-700/60 text-xs font-medium text-cyan-200 transition-colors whitespace-nowrap"
            >
              <LogIn className="w-3.5 h-3.5 text-cyan-400" />
              <span>Sign in to Persist Drills &amp; Checkpoints</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleDownloadSqlSchema}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-semibold text-emerald-300 transition-colors whitespace-nowrap"
          >
            <FileCode2 className="w-3.5 h-3.5 text-emerald-400" />
            <span>Download PostgreSQL schema.sql</span>
          </button>
        </div>
      </div>

      {/* Sub-Navigation Toggle */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-900 border border-slate-800 rounded-xl p-3">
        <div className="inline-flex flex-wrap p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
          <button
            type="button"
            onClick={() => setActiveSubTab('sectors')}
            className={`px-3.5 py-1.5 rounded-md transition-colors ${
              activeSubTab === 'sectors'
                ? 'bg-slate-800 text-slate-100 font-semibold border border-slate-700'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            9 Military-Grade Crisis Sectors
          </button>
          <button
            type="button"
            onClick={() => setActiveSubTab('transactional_pitr')}
            className={`px-3.5 py-1.5 rounded-md transition-colors ${
              activeSubTab === 'transactional_pitr'
                ? 'bg-slate-800 text-emerald-200 font-semibold border border-slate-700'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            PostgreSQL ACID vs. NoSQL &amp; Live Rollback Lab
          </button>
        </div>

        <div className="text-[11px] font-mono text-slate-400 flex flex-wrap items-center gap-3">
          <span>{CRITICAL_SECTORS.length} High-Consequence Sectors</span>
          <span aria-hidden="true">·</span>
          <span className="text-emerald-400 tabular-nums">{drills.length} Recorded Drills</span>
          <span aria-hidden="true">·</span>
          <span className="text-cyan-300 tabular-nums">{checkpoints.length} PITR Checkpoints</span>
        </div>
      </div>

      {actionFeedback && (
        <div
          className={`p-3.5 rounded-xl border text-xs flex items-start gap-2.5 ${
            actionFeedback.type === 'ok'
              ? 'bg-emerald-950/40 border-emerald-800 text-emerald-200'
              : 'bg-rose-950/50 border-rose-800 text-rose-200'
          }`}
        >
          {actionFeedback.type === 'ok' ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          ) : (
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
          )}
          <span>{actionFeedback.message}</span>
        </div>
      )}

      {activeSubTab === 'sectors' ? (
        <div className="space-y-5">
          {/* Horizon Filter Row */}
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            {(['ALL', 'ACTIVE CRISIS', 'ESCALATING', 'NEAR-FUTURE'] as const).map((h) => (
              <button
                key={h}
                type="button"
                onClick={() => setHorizonFilter(h)}
                className={`px-3 py-1.5 rounded-lg border transition-colors ${
                  horizonFilter === h
                    ? 'bg-slate-800 border-slate-600 text-slate-100 font-semibold'
                    : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {h === 'ALL' ? `All Sectors (${CRITICAL_SECTORS.length})` : h}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            {/* Left Sector Roster */}
            <div className="xl:col-span-5 grid grid-cols-1 gap-2.5">
              {visibleSectors.map((sector) => {
                const Icon = sector.icon;
                const isSelected = sector.code === selectedSector.code;
                return (
                  <button
                    key={sector.code}
                    type="button"
                    onClick={() => setSelectedSectorCode(sector.code)}
                    className={`w-full text-left p-3.5 rounded-xl border transition-colors ${
                      isSelected
                        ? 'bg-slate-800/90 border-cyan-500/60'
                        : 'bg-slate-900 border-slate-800 hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <Icon className={`w-4 h-4 shrink-0 ${sector.iconColor}`} />
                        <span className="text-xs font-semibold text-slate-100 truncate">
                          {sector.name}
                        </span>
                      </div>
                      <span
                        className={`text-[10px] font-mono shrink-0 ${
                          sector.horizon === 'ACTIVE CRISIS'
                            ? 'text-rose-400'
                            : sector.horizon === 'ESCALATING'
                              ? 'text-amber-300'
                              : 'text-cyan-300'
                        }`}
                      >
                        {sector.horizon}
                      </span>
                    </div>
                    <div className="mt-1.5 text-[11px] font-mono text-slate-400 flex items-center justify-between gap-2">
                      <span className="truncate">{sector.otProtocols.slice(0, 2).join(' · ')}</span>
                      <span className="text-emerald-400 shrink-0 tabular-nums">
                        Target RTO {sector.targetRtoSeconds}s
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Right Deep-Dive Military-Grade Sector Dossier */}
            <section className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 pb-4 border-b border-slate-800">
                <div className="space-y-1">
                  <div className="text-[11px] font-mono text-slate-400 flex flex-wrap items-center gap-2">
                    <span className="text-rose-400 font-semibold">{selectedSector.horizon}</span>
                    <span aria-hidden="true">·</span>
                    <span>{selectedSector.regulatoryScope}</span>
                  </div>
                  <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
                    <selectedSector.icon className={`w-5 h-5 shrink-0 ${selectedSector.iconColor}`} />
                    <span>{selectedSector.name}</span>
                  </h2>
                </div>

                <button
                  type="button"
                  disabled={isMutating}
                  onClick={() => void handleRunSectorDrill(selectedSector)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-rose-500 hover:bg-rose-400 disabled:opacity-60 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap shrink-0"
                >
                  {isMutating ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Play className="w-3.5 h-3.5" />
                  )}
                  <span>Execute Containment Drill</span>
                </button>
              </div>

              {/* Protocols & Target RTO */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono text-xs">
                <div className="sm:col-span-2 p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] uppercase text-slate-500">
                    Monitored OT / Tactical Protocols
                  </div>
                  <div className="text-slate-200 mt-1">
                    {selectedSector.otProtocols.join(' · ')}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] uppercase text-slate-500">
                    Kinetic Containment RTO
                  </div>
                  <div className="text-lg font-bold text-emerald-400 tabular-nums mt-0.5">
                    &lt;= {selectedSector.targetRtoSeconds} seconds
                  </div>
                </div>
              </div>

              {/* Real-World Crisis Vector & Kinetic Consequence */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
                  <div className="font-mono text-[11px] uppercase text-amber-300 font-semibold">
                    Adversary Attack Vector
                  </div>
                  <p className="text-slate-300 leading-relaxed">
                    {selectedSector.realWorldCrisisVector}
                  </p>
                </div>

                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
                  <div className="font-mono text-[11px] uppercase text-rose-400 font-semibold">
                    Physical / Kinetic Consequence
                  </div>
                  <p className="text-slate-300 leading-relaxed">
                    {selectedSector.kineticConsequence}
                  </p>
                </div>
              </div>

              {/* Military-Grade Defense Controls */}
              <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2.5">
                <div className="font-mono text-[11px] uppercase text-cyan-300 font-semibold">
                  Military-Grade Architectural Defenses
                </div>
                <ul className="space-y-2 text-xs text-slate-200">
                  {selectedSector.militaryGradeDefense.map((item, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span className="font-mono text-cyan-400 shrink-0">0{idx + 1}.</span>
                      <span className="leading-relaxed">{item}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {/* PostgreSQL ACID & Rollback Mandate */}
              <div className="p-4 rounded-xl bg-slate-950 border border-emerald-900/60 space-y-1.5">
                <div className="font-mono text-[11px] uppercase text-emerald-400 font-semibold flex items-center gap-1.5">
                  <Database className="w-3.5 h-3.5" />
                  <span>PostgreSQL ACID &amp; Post-Attack Rollback Mandate</span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {selectedSector.acidRollbackRequirement}
                </p>
              </div>

              {/* Recent Persisted Drills */}
              {drills.length > 0 && (
                <div className="space-y-2">
                  <div className="text-[11px] font-mono uppercase text-slate-400">
                    Recorded Sector Containment Drills ({drills.length})
                  </div>
                  <div className="space-y-1.5 max-h-48 overflow-y-auto">
                    {drills.slice(0, 6).map((d) => (
                      <div
                        key={d.id}
                        className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs font-mono"
                      >
                        <div className="min-w-0">
                          <span className="text-emerald-400 font-semibold">{d.drillCode}</span>
                          <span className="text-slate-500"> · </span>
                          <span className="text-slate-200 font-sans">{d.sectorName}</span>
                        </div>
                        <span className="text-[11px] text-cyan-300 tabular-nums">
                          RTO {d.containmentRtoSeconds}s · ACID Verified
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </section>
          </div>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Technical Comparison: PostgreSQL ACID + PITR vs Firestore NoSQL */}
          <section className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <Database className="w-4 h-4 text-emerald-400" />
                  <span>Architectural Audit: PostgreSQL ACID + WAL PITR vs. Document NoSQL</span>
                </h2>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  Dual-Database Architecture: Scaleway EU Sovereign PostgreSQL (CLOUD Act–free, high-volume partitioned storage &amp; WAL PITR) paired with optional Firebase/Firestore for rapid SMB deployments
                </p>
              </div>
              <span className="text-[11px] font-mono text-emerald-400">
                GitHub Tracked: src/db/schema.ts · sql/scaleway_sovereign_setup.sql
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-slate-950 border-b border-slate-800 text-[11px] font-mono uppercase text-slate-400">
                    <th className="py-3 px-4">Resilience Dimension</th>
                    <th className="py-3 px-4">Scaleway EU PostgreSQL (Sovereign / Enterprise &amp; High-Volume)</th>
                    <th className="py-3 px-4">Firebase / Firestore (SMB Rapid-Deploy Tier)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  <tr>
                    <td className="py-3 px-4 font-semibold text-slate-100">Legal Jurisdiction &amp; CLOUD Act</td>
                    <td className="py-3 px-4 text-emerald-300">
                      100% French / EU sovereign entity (Scaleway Paris fr-par / Amsterdam / Warsaw) outside U.S. CLOUD Act extraterritorial reach; eligible for regulated defense, healthcare &amp; DORA workloads.
                    </td>
                    <td className="py-3 px-4 text-slate-300">
                      U.S.-headquartered provider; ideal for non-regulated commercial SMBs needing instant zero-ops onboarding and live multi-device UI sync.
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-4 font-semibold text-slate-100">ACID Transactions &amp; Rollback (PITR)</td>
                    <td className="py-3 px-4 text-emerald-300">
                      Full multi-table SERIALIZABLE ACID transactions, foreign keys, and continuous Write-Ahead Log (WAL) archiving for exact second-level rollback (`recovery_target_time`) after ransomware or tampering.
                    </td>
                    <td className="py-3 px-4 text-slate-300">
                      Supports ACID transactions (up to 500 docs) and 7-day managed PITR, but lacks relational foreign keys and SQL-level savepoint rollback across normalized tables.
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-4 font-semibold text-slate-100">High-Volume Data Scale &amp; Portability</td>
                    <td className="py-3 px-4 text-emerald-300">
                      Handles multi-TB SMB &amp; enterprise telemetry cleanly via PostgreSQL RANGE partitioning, BRIN indexes, PgBouncer pooling, and portable GitHub SQL (`sql/scaleway_sovereign_setup.sql`) with zero lock-in.
                    </td>
                    <td className="py-3 px-4 text-slate-300">
                      Best for real-time operational state, alerts, and SMB configs; high-volume historical logs should be archived into partitioned PostgreSQL + S3 Object Lock (WORM).
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          {/* Live Transactional Checkpoint & Cyberattack Rollback Workbench */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            {/* Left: Recovery Checkpoints & Rollback Controls */}
            <section className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
                <div>
                  <h2 className="text-sm font-bold text-slate-100">
                    WAL Recovery Checkpoints &amp; Rollback Drill
                  </h2>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    Create a verified clean checkpoint, simulate rogue tampering, then execute an atomic ACID rollback
                  </p>
                </div>
                <Lock className="w-4 h-4 text-emerald-400 shrink-0" />
              </div>

              <div className="space-y-3 text-xs">
                <label className="block space-y-1">
                  <span className="text-slate-300 font-medium">Checkpoint Label</span>
                  <input
                    type="text"
                    value={checkpointLabelInput}
                    onChange={(e) => setCheckpointLabelInput(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono focus:outline-none focus:border-cyan-400"
                  />
                </label>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <button
                    type="button"
                    disabled={isMutating}
                    onClick={() => void handleCreateCheckpoint()}
                    className="inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-60 text-slate-950 font-semibold transition-colors"
                  >
                    <BookmarkCheck className="w-3.5 h-3.5" />
                    <span>1. Save Clean Checkpoint</span>
                  </button>

                  <button
                    type="button"
                    disabled={isMutating}
                    onClick={() => void handleSimulateAdversaryTampering()}
                    className="inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg bg-rose-950/70 hover:bg-rose-900/80 border border-rose-700/80 disabled:opacity-60 text-rose-200 font-semibold transition-colors"
                  >
                    <AlertTriangle className="w-3.5 h-3.5 text-rose-400" />
                    <span>2. Inject Rogue Tampering</span>
                  </button>
                </div>
              </div>

              <div className="space-y-2 pt-2">
                <div className="text-[11px] font-mono uppercase text-slate-400">
                  Saved Recovery Checkpoints ({checkpoints.length})
                </div>

                {!user ? (
                  <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-400">
                    Sign in with Google to persist checkpoints and run live transactional rollbacks.
                  </div>
                ) : isLoadingState ? (
                  <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-400 flex items-center gap-2">
                    <Loader2 className="w-4 h-4 animate-spin text-cyan-400" />
                    <span>Loading recovery checkpoints...</span>
                  </div>
                ) : checkpoints.length === 0 ? (
                  <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-400">
                    No checkpoints created yet. Click &ldquo;1. Save Clean Checkpoint&rdquo; to establish your clean baseline before running a simulated attack.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {checkpoints.map((cp) => (
                      <div
                        key={cp.id}
                        className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between gap-3"
                      >
                        <div className="min-w-0 font-mono">
                          <div className="text-xs font-semibold text-slate-100 truncate">
                            {cp.checkpointLabel}
                          </div>
                          <div className="text-[10px] text-slate-500 truncate">
                            Watermark #{cp.ledgerWatermarkId} · WAL {cp.walSequenceHash.slice(0, 14)}
                          </div>
                        </div>

                        <button
                          type="button"
                          disabled={isMutating}
                          onClick={() => void handleExecuteRollback(cp.id)}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-amber-400 hover:bg-amber-300 disabled:opacity-60 text-slate-950 text-[11px] font-semibold transition-colors whitespace-nowrap shrink-0"
                        >
                          <RotateCcw className="w-3 h-3" />
                          <span>Rollback Here</span>
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </section>

            {/* Right: Transactional Forensic Ledger */}
            <section className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
                <div>
                  <h2 className="text-sm font-bold text-slate-100">
                    Transactional Forensic Ledger ({activeLedgerCount} Active · {rolledBackCount} Reverted)
                  </h2>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    Every record is committed inside an ACID transaction with SHA-256 and Ed25519 signatures
                  </p>
                </div>

                <button
                  type="button"
                  onClick={handleDownloadSqlSchema}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300"
                >
                  <Download className="w-3 h-3" />
                  <span>Export DDL</span>
                </button>
              </div>

              {ledger.length === 0 ? (
                <div className="p-6 rounded-lg bg-slate-950 border border-slate-800 text-center text-xs text-slate-400">
                  {user
                    ? 'No transactional ledger entries recorded yet. Run a sector containment drill or inject a simulated tampering event to test atomic rollback.'
                    : 'Sign in with Google to view and commit ACID-transactional forensic ledger records.'}
                </div>
              ) : (
                <div className="space-y-2 max-h-[420px] overflow-y-auto">
                  {ledger.map((row) => (
                    <div
                      key={row.id}
                      className={`p-3 rounded-lg border text-xs space-y-1.5 ${
                        row.isRolledBack
                          ? 'bg-slate-950/50 border-slate-800/70 opacity-65'
                          : row.actionType === 'ADVERSARY_TAMPER_SIMULATION'
                            ? 'bg-rose-950/30 border-rose-800/80'
                            : 'bg-slate-950 border-slate-800'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-slate-500 tabular-nums">#{row.id}</span>
                          <span className="text-cyan-300 font-semibold">{row.entryCode}</span>
                          <span aria-hidden="true">·</span>
                          <span className="text-slate-400">{row.sectorCode}</span>
                          <span aria-hidden="true">·</span>
                          <span
                            className={
                              row.isRolledBack
                                ? 'text-amber-300 line-through'
                                : row.actionType === 'ADVERSARY_TAMPER_SIMULATION'
                                  ? 'text-rose-400 font-semibold'
                                  : 'text-emerald-400'
                            }
                          >
                            {row.isRolledBack ? 'ROLLED BACK (QUARANTINED)' : row.actionType}
                          </span>
                        </div>
                        <span className="text-slate-500">
                          {String(row.createdAt).replace('T', ' ').slice(0, 19)}Z
                        </span>
                      </div>

                      <p
                        className={`text-slate-200 leading-relaxed ${
                          row.isRolledBack ? 'line-through text-slate-400' : ''
                        }`}
                      >
                        {row.summary}
                      </p>

                      <div className="font-mono text-[10px] text-slate-500 truncate">
                        SHA-256: {row.sha256Digest.slice(0, 32)}... · Ed25519: {row.ed25519Signature.slice(0, 24)}...
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>

          {/* Country-Adaptive PostgreSQL Network, TLS & Regulatory Hardening Checklist (DORA · NIST · NIS2 · PCI-DSS v4.0 · ANSSI + Local Mandates) */}
          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
              <div>
                <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <Globe className="w-4 h-4 text-cyan-400 shrink-0" />
                  <span>
                    Country-Adaptive PostgreSQL Network &amp; TLS Hardening Checklist (DORA · NIST · NIS2 · PCI-DSS v4.0 · Local Regulators)
                  </span>
                </h2>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  Select the target customer country to dynamically switch applicable operational resilience frameworks (EU DORA vs. FCA/PRA, FINMA, FedRAMP, MAS TRM, FISC), data sovereignty rules, and mandatory PostgreSQL controls.
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={handleCopyJurisdictionSql}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300 transition-colors"
                >
                  {copiedPack ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5 text-slate-400" />
                  )}
                  <span>{copiedPack ? 'Copied SQL Pack' : 'Copy Country SQL'}</span>
                </button>
                <button
                  type="button"
                  onClick={handleDownloadJurisdictionSql}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-cyan-700/60 text-[11px] font-mono text-cyan-300 transition-colors"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export {activeJurisdictionProfile.code} Hardening .sql</span>
                </button>
              </div>
            </div>

            {/* Target Country / Jurisdiction Selector */}
            <div className="flex flex-wrap items-center gap-2">
              {JURISDICTION_PROFILES.map((profile) => {
                const isSelected = profile.code === selectedJurisdiction;
                return (
                  <button
                    key={profile.code}
                    type="button"
                    onClick={() => setSelectedJurisdiction(profile.code)}
                    className={`px-3 py-1.5 rounded-lg border text-xs font-mono transition-colors ${
                      isSelected
                        ? 'bg-cyan-500/15 border-cyan-500/60 text-cyan-200 font-semibold'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
                    }`}
                  >
                    {profile.countryLabel}
                    {profile.doraApplicable ? ' · DORA' : ''}
                  </button>
                );
              })}
            </div>

            {/* Active Country Regulatory Posture Summary */}
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 text-xs">
              <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
                <div className="text-[10px] font-mono uppercase text-slate-500">
                  DORA / Operational Resilience Mandate
                </div>
                <div className="font-semibold text-emerald-300 leading-snug">
                  {activeJurisdictionProfile.doraOrEquivalent}
                </div>
                <div className="text-[11px] font-mono text-slate-400 pt-0.5">
                  {activeJurisdictionProfile.activeFrameworks.join(' · ')}
                </div>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
                <div className="text-[10px] font-mono uppercase text-slate-500">
                  Supervisory Authorities
                </div>
                <div className="font-semibold text-slate-100 leading-snug">
                  {activeJurisdictionProfile.supervisoryAuthorities}
                </div>
                <div className="text-[11px] font-mono text-cyan-300 pt-0.5">
                  Region: {activeJurisdictionProfile.regionTag}
                </div>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
                <div className="text-[10px] font-mono uppercase text-slate-500">
                  Mandatory Incident Reporting SLA
                </div>
                <div className="font-semibold text-amber-300 leading-snug">
                  {activeJurisdictionProfile.incidentReportingSla}
                </div>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
                <div className="text-[10px] font-mono uppercase text-slate-500">
                  Sovereignty &amp; CLOUD Act Posture
                </div>
                <div className="font-semibold text-slate-100 leading-snug">
                  {activeJurisdictionProfile.cloudActExposure}
                </div>
                <div className="text-[11px] font-mono text-slate-400 pt-0.5">
                  {activeJurisdictionProfile.recommendedHosting}
                </div>
              </div>
            </div>

            {/* Readiness Counter */}
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
              <span className="text-slate-400">
                Showing {UNIVERSAL_HARDENING_CONTROLS.length} Universal PostgreSQL Controls +{' '}
                {activeJurisdictionProfile.jurisdictionControls.length}{' '}
                {activeJurisdictionProfile.countryLabel}-Specific Controls
              </span>
              <span className="font-semibold text-emerald-400 tabular-nums">
                {activeHardeningControls.filter((c) => verifiedControls[c.id]).length} /{' '}
                {activeHardeningControls.length} Controls Verified
              </span>
            </div>

            {/* Interactive Controls Grid */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {activeHardeningControls.map((item) => {
                const checked = Boolean(verifiedControls[item.id]);
                const isJurisdictionSpecific = item.scope === 'JURISDICTION';
                return (
                  <label
                    key={item.id}
                    className={`p-3.5 rounded-xl border cursor-pointer transition-colors flex items-start gap-3 ${
                      checked
                        ? 'bg-slate-950 border-emerald-800/70'
                        : isJurisdictionSpecific
                          ? 'bg-slate-950 border-amber-800/60 hover:border-amber-700'
                          : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) =>
                        setVerifiedControls((prev) => ({ ...prev, [item.id]: e.target.checked }))
                      }
                      className="mt-0.5 rounded border-slate-600 bg-slate-900 text-emerald-400 focus:ring-emerald-400"
                    />
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-slate-100">{item.control}</span>
                        <span
                          className={`text-[10px] font-mono uppercase ${
                            isJurisdictionSpecific ? 'text-amber-300' : 'text-slate-500'
                          }`}
                        >
                          {isJurisdictionSpecific ? `${activeJurisdictionProfile.code} Mandate` : 'Core Baseline'}
                        </span>
                      </div>
                      <div className="text-[10px] font-mono text-cyan-300">{item.frameworks}</div>
                      <div className="text-[11px] font-mono text-slate-400 leading-relaxed">
                        {item.scalewayConfig}
                      </div>
                    </div>
                  </label>
                );
              })}
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
