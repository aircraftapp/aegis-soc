# Legacy & Next-Generation Technology Integration Guide (Under Active OEM Warranty)

> **Architectural Mandate:** AegisCore XDR integrates with both **legacy hardware/software platforms operating under active OEM warranty or regulatory safety certification** and **next-generation cloud-native, eBPF, and post-quantum infrastructures** without voiding vendor support contracts, breaching tamper seals, or modifying vendor-signed appliance kernels.

---

## 1. OEM Warranty Preservation Invariants (Zero-Void Contract)

Enterprise perimeter appliances, mainframes, medical/industrial OT controllers, and FIPS 140-3 HSMs lose OEM RMA eligibility and vendor TAC support the moment an unauthorized binary, kernel module, or root-shell modification is introduced. AegisCore enforces five non-negotiable integration invariants:

| Invariant | Warranty-Safe Permitted Mechanism | Strictly Prohibited (Warranty-Voiding) |
| :--- | :--- | :--- |
| **Zero Appliance Kernel Tampering** | External out-of-band telemetry collection via Syslog-TLS (RFC 5424), IPFIX/NetFlow v9 (RFC 7011), Read-Only SNMPv3 AuthPriv, or vendor-published REST/NETCONF APIs | Installing unsigned root agents, loading third-party `.ko` kernel modules, unlocking appliance bash/expert shells to patch vendor binaries |
| **Passive Wire Visibility** | External passive optical TAPs, switch SPAN/RSPAN mirrors, or unidirectional hardware data-diodes (ANSSI/EAL4+ certified for OT/ICS) | Inserting uncertified inline Linux bridges inside OEM chassis or breaking chassis tamper-evident warranty seals |
| **Vendor-Approved Policy Enforcement** | Pushing dynamic blocklists via native External Dynamic Lists (EDL), BGP FlowSpec / RTBH peering, RADIUS CoA, or signed vendor Policy APIs | Direct manipulation of internal SQLite/PostgreSQL appliance databases or undocumented CLI debug flags |
| **Non-Intrusive SIEM Ingestion** | Exporting SHA-256 verified structured JSON compliance payloads from `ThreatIntelFeed` (`warranty_safe_siem_ingestion: ZERO_VOID_COMPLIANT`) to SIEM collectors via TLS 1.3 | Replacing vendor-bundled log forwarders on closed appliances with unsupported custom daemons |
| **Deterministic Change & Rollback** | Versioned configuration snapshots, pre-change OEM support ticket cross-references, and single-command EDL/BGP route withdrawal (< 15 seconds) | Irreversible firmware downgrades, disabling Secure Boot / TPM attestation, or removing vendor telemetry hooks required by SLA |

---

## 2. Legacy Technologies Under Active OEM Warranty — Integration Matrix

The table below defines approved, zero-void integration paths for brownfield and legacy assets still covered by OEM SmartNet, FortiCare, J-Care, IBM Passport Advantage, or IEC 62443 safety warranties:

| Legacy Platform / Asset Class | OEM Warranty Scope | Warranty-Safe Telemetry Ingestion | Warranty-Safe Control / Enforcement | Prohibited Actions | Regulatory Alignment |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Cisco ASA / Firepower FTD / IOS-XE** | Cisco SmartNet / TAC | Syslog-TLS (RFC 5424), NetFlow v9 / IPFIX, FMC REST API (read-only service account) | Cisco FMC Security Intelligence Feed (HTTPS EDL) & eBGP RTBH peering | Installing third-party binaries in FTD expert shell (`expert` root) | NIS2 Art. 21, DORA Art. 9, PCI-DSS v4.0.1 |
| **Fortinet FortiGate (FortiOS 6.x–7.x)** | FortiCare Hardware RMA | FortiAnalyzer Syslog-TLS, sFlow/NetFlow, Read-Only REST API token | Native Threat Feed / External Connector (HTTPS JSON/IP list) | Modifying FortiOS filesystem or running unsupported proxy shims on appliance | NIS2, ANSSI RéCyF, ISO 27001 A.8.20 |
| **Juniper SRX / MX Series (Junos OS)** | Juniper J-Care | Structured Syslog-TLS, J-Flow (IPFIX), NETCONF over SSH | Junos Sky ATP / Dynamic Address Feed & BGP FlowSpec (RFC 8955) | Loading unsigned FreeBSD binaries onto Junos Routing Engine | LPM OIV, DORA Art. 10, RFC 6811 RPKI |
| **Check Point Quantum / Gaia** | Check Point Enterprise Support | Log Exporter (`cp_log_export` TLS), Management Web API v1.9 | Generic Data Center / External IoC Feed (`ioc_feeds`) | Modifying Gaia OS kernel parameters outside `clish` / `fwkern.conf` guidance | NIS2 Art. 21, ISO 27001 |
| **IBM z/OS Mainframe & IBM i (AS/400)** | IBM Hardware Maintenance & S&S | SMF Type 80/83/119 records via IBM Z Common Data Provider (CDP) -> Syslog-TLS / JSON | RACF / ACF2 / Top Secret change-ticket workflow via approved REST gateway | Installing non-IBM exits into z/OS APF-authorized libraries | DORA Art. 11, PCI-DSS v4.0.1, SOX |
| **Legacy Windows Server (2012 R2 ESU / 2016) & Active Directory** | Microsoft ESU / Unified Support | Windows Event Forwarding (WEF) via native WinRM/Kerberos to Collector -> SIEM JSON | Group Policy (GPO) firewall rules & Kerberos krbtgt rotation via native AD cmdlets | Injecting unsigned kernel drivers or unsupported hooking DLLs into `lsass.exe` | NIS2, ANSSI AD Tiering, ISO 27001 |
| **Oracle Solaris 11 / IBM AIX 7.x** | Oracle Premier / IBM Support | Native `auditd` / `syslogd` TLS forwarding & read-only SNMPv3 AuthPriv | Perimeter micro-segmentation at upstream firewall / VLAN ACL | Replacing system libc or patching vendor kernel modules | DORA, LPM OIV |
| **OT / SCADA PLCs (Siemens S7, Schneider Modicon, Rockwell)** | OEM Safety & SIL Certification (IEC 61508) | Passive Optical TAP -> Out-of-Band DPI Sensor -> Unidirectional Hardware Data-Diode | Upstream Purdue Level 3.5 DMZ Firewall / Industrial Proxy block (zero active scans) | Active port scanning, installing endpoint agents, or altering PLC ladder/firmware outside OEM outage | IEC 62443-3-3, NIS2 Energy/Water, LPM OIV |
| **Thales Luna Network HSM 7** | Thales FIPS 140-3 Level 3 Hardware Seal | Read-only NTLS/REST audit log pull (`audit log tarlogs`) & SNMPv3 health traps | Dual-custody PED / Quorum policy operations only | Opening HSM chassis, altering appliance OS, or exporting raw private keys | ANSSI PQC Phase 2, eIDAS, DORA Art. 9 |

---

## 3. Next-Generation & Sovereign Technologies — Integration Matrix

Modern workloads and sovereign security planes support deep programmable telemetry and automated closed-loop remediation natively:

| Next-Gen Technology | Native Telemetry Interface | Automated Containment / Policy Plane | Cryptographic & Identity Trust |
| :--- | :--- | :--- | :--- |
| **Linux eBPF / XDP & Cilium / Tetragon** | Kernel ring-buffer events, Cilium Hubble gRPC, OpenTelemetry OTLP | XDP line-rate IP/CIDR drop maps & CiliumNetworkPolicy CRD reconciliation | SPIFFE/SPIRE mTLS workload identities (X.509 SVID) |
| **OpenBSD PF & FreeBSD IPFW / dummynet** | `pflog` structured binary-to-JSON stream, `bgpctl` RIB/RPKI JSON | Dynamic `<aegiscore_block>` PF tables (`pfctl -t ... -T replace`) & OpenBGPD RTBH | RPKI ROA validation (`rpki-client`) + WireGuard PQC hybrid |
| **VMware NSX-T 4.2 (DFW + ATP) & Avi WAF** | NSX Intelligence flow logs, Syslog-TLS, Policy Manager REST API | Dynamic NSGroup IPSet updates via Policy API & Avi WAF Bot/IP reputation groups | vSphere TPM 2.0 attestation + NSX Federation TLS 1.3 |
| **Post-Quantum ZTNA (ML-KEM-768/1024 & ETSI QKD 014)** | HKDF-SHA384 tunnel metrics, FIPS 203/204/205 handshake telemetry | Automated cipher downgrade rejection & ephemeral key re-keying | NIST FIPS 203 (ML-KEM) + FIPS 204 (ML-DSA) + Thales Luna HSM 7 |
| **Cloud-Native SIEMs (Elastic 8.11, Splunk HEC, Sentinel ASIM, QRadar)** | Direct HTTPS TLS 1.3 JSON ingestion of `ThreatIntelFeed` compliance payloads | Automated SOAR playbooks, watchlists, and SHA-256 chain-of-custody verification | OAuth 2.0 / HEC Token / Managed Identity with short-lived rotation |
| **Autonomous System & BGP Routing Telemetry** | Automated RIPEstat / IRR / RPKI ROA batch sweep (`ThreatIntelAsnLookupTool`) | Automated OpenBGPD / FRR prefix-list & AS-Path deny rule synthesis | RFC 6811 RPKI Origin Validation & RFC 8205 BGPsec readiness |

---

## 4. Hybrid Bridge Architecture: Uniting Legacy & Next-Gen Under One SIEM Pipeline

To operate a single SOC glass pane across 20-year-old OEM-warranted infrastructure and modern eBPF/PQC clusters, deploy a **3-Layer Warranty-Safe Mediation Fabric**:

```text
[ Legacy OEM Appliances & OT PLCs ]                [ Next-Gen eBPF / NSX-T / PQC Nodes ]
  (Cisco / FortiGate / IBM z/OS / PLCs)              (Cilium / OpenBSD PF / ML-KEM ZTNA)
                 │                                                    │
    Syslog-TLS / IPFIX / Optical TAP /                   OTLP gRPC / Hubble / Policy REST /
    Unidirectional Data-Diode (Zero Agent)               Automated ASN/BGP Sweep Engine
                 │                                                    │
                 └─────────────────────────┬──────────────────────────┘
                                           ▼
                 ┌────────────────────────────────────────────────────┐
                 │  AegisCore Mediation & Normalization Bus (TLS 1.3) │
                 │  • Automated ASN/BGP Origin & Carrier Enrichment   │
                 │  • Warranty-Safe Schema Envelope (SHA-256 Sealed)  │
                 │  • Zero-Void Guardrail Policy Validator            │
                 └─────────────────────────┬──────────────────────────┘
                                           ▼
     ┌────────────────────┬────────────────┴───────────────┬────────────────────┐
     ▼                    ▼                                ▼                    ▼
Elastic ECS 8.11     Splunk HEC JSON             Microsoft Sentinel ASIM   IBM QRadar LEEF-JSON
```

---

## 5. Warranty-Safe SIEM JSON Compliance Ingestion Recipes

Every export triggered by the **Export SIEM JSON Compliance** button in `ThreatIntelFeed` embeds:
1. `integrity.sha256` — Cryptographic digest over the compliance event set for DORA/NIS2 audit chain of custody.
2. `warranty_safe_siem_ingestion` — Machine-readable attestation confirming `oem_warranty_status: "ZERO_VOID_COMPLIANT"`, `appliance_kernel_modification: false`, and supported passive/API bridges.
3. `automated_bgp_carrier_telemetry` — Live automated ASN origin, RPKI ROA status, DFZ visibility %, and upstream Tier-1 transit carriers swept across the filtered ThreatIntelFeed IOCs.

### 5.1 Elastic SIEM (ECS 8.11 Bulk Ingest API)
```bash
curl -X POST "https://siem-elastic.corp.internal:9200/logs-aegiscore.cti-default/_doc" \
  -H "Authorization: ApiKey ${ELASTIC_INGEST_API_KEY}" \
  -H "Content-Type: application/json" \
  --data-binary @aegiscore_siem_elastic_ecs_compliance_all_YYYY-MM-DD.json
```

### 5.2 Splunk HTTP Event Collector (HEC JSON)
```bash
curl -X POST "https://splunk-hec.corp.internal:8088/services/collector/event" \
  -H "Authorization: Splunk ${SPLUNK_HEC_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"sourcetype\":\"aegiscore:cti:compliance\",\"index\":\"secops_cti\",\"event\":$(cat aegiscore_siem_splunk_hec_compliance_all_YYYY-MM-DD.json)}"
```

### 5.3 Microsoft Sentinel (Logs Ingestion API / ASIM Watchlist)
```bash
curl -X POST "${SENTINEL_DCE_ENDPOINT}/dataCollectionRules/${DCR_IMMUTABLE_ID}/streams/Custom-AegisCoreCTI_CL?api-version=2023-01-01" \
  -H "Authorization: Bearer ${AZURE_ACCESS_TOKEN}" \
  -H "Content-Type: application/json" \
  --data-binary @aegiscore_siem_sentinel_asim_compliance_all_YYYY-MM-DD.json
```

### 5.4 IBM QRadar (HTTP Receiver / Reference Set Ingestion)
```bash
curl -X POST "https://qradar.corp.internal/api/reference_data/sets/bulk_load/AegisCore_WarrantySafe_CTI" \
  -H "SEC: ${QRADAR_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  --data-binary @aegiscore_siem_qradar_json_compliance_all_YYYY-MM-DD.json
```

---

## 6. Overlay & Control-Plane Fabrics: VXLAN, GENEVE, BGP EVPN & Next-Gen Alternatives

AegisCore's SIEM JSON Compliance exporter (`overlay_fabric_containment`) and Automated ASN/BGP Lookup Tool synthesize fabric-specific containment directives across both brownfield OEM-warranted overlays and modern low-overhead alternatives:

| Architecture | Normative Standards | Wire Overhead | Best Deployment Fit | SOC Containment Directive |
| :--- | :--- | :---: | :--- | :--- |
| **BGP EVPN + VXLAN** | RFC 7348, RFC 7432, RFC 8365, RFC 9136 | 50 B (UDP/4789) | Multi-vendor OEM spine-leaf switches under SmartNet/Arista/J-Care warranty | Withdraw / deny EVPN Route-Type 5 IP Prefix in tenant L3 VNI (`10440`) |
| **GENEVE + Option-TLV** | RFC 8926, RFC 8927, RFC 9136 EVPN | 58+ B (UDP/6081) | VMware NSX-T 4.2, Open vSwitch / OVN, AWS GWLB requiring extensible metadata | Enforce Critical (`C=1`) Option-TLV Class `0x0108` Type `0x81` fail-closed drop |
| **SRv6 uSID (Next-Gen Suggestion)** | RFC 8986, RFC 8754, RFC 9252, RFC 9352 | 40 B (IPv6 SRH) | Unifying Data Center + WAN DCI over native IPv6 without UDP VXLAN/MPLS complexity | Steer matching IOC prefix to `End.DT4` drop/scrubbing VRF via BGP EVPN |
| **Cilium eBPF Native + WireGuard ML-KEM (Next-Gen Suggestion)** | BGP RFC 4271, FIPS 203 ML-KEM-768 | 0 B overlay encap | Kubernetes & Linux fleets eliminating VXLAN/GENEVE MTU tax entirely | Line-rate kernel `xdp_cti_deny` BPF map drop + SPIFFE L7 identity block |
| **VXLAN-GPE + NSH (SFC Upgrade)** | RFC 8300 (NSH), draft-ietf-nvo3-vxlan-gpe | 66 B (UDP/4790) | Steering legacy VXLAN tenant traffic through ordered inline IDS/WAF appliances | Reclassify NSH Service Path ID (SPI/SI) into out-of-band DPI quarantine chain |

---

## 7. Pre-Deployment Warranty Sign-Off Checklist

Before onboarding any legacy system under active OEM warranty into AegisCore XDR:
1. **Verify OEM Support Matrix:** Confirm firmware/OS version is within vendor support lifecycle and record the OEM Service Contract / RMA ID in `HardwareInventoryLifecycleTracker`.
2. **Enforce Read-Only Credentials:** Provision dedicated least-privilege API/SNMPv3/Syslog service accounts with zero write/config privilege for passive ingestion tiers.
3. **Validate Zero-Void Mode:** Confirm `appliance_kernel_modification: false` and `ingestion_mode: PASSIVE_TAP_AND_CERTIFIED_API_ONLY` in the SIEM compliance export receipt.
4. **Test Instant Rollback:** Verify that revoking the HTTPS EDL URL or withdrawing the BGP RTBH / EVPN Type-5 route restores the appliance to baseline state in under 15 seconds with zero reboot.
5. **Archive Signed Evidence:** Store the SHA-256 SIEM JSON compliance receipt and change-ticket hash in the DORA/NIS2 Evidence Vault for annual audit verification.
