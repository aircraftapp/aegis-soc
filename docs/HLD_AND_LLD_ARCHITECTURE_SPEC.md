# AegisCore XDR — High-Level Design (HLD) & Low-Level Design (LLD) Architecture Specification

> **Document Purpose:** Authoritative **High-Level Design (HLD)** and **Low-Level Design (LLD)** engineering specification for **AegisCore XDR & Unified Multi-OS Firewall Command Center**, mirroring the interactive `ArchitectureHldLldBlueprintPanel` workbench inside **System Architecture**.

---

## Part 1: High-Level Design (HLD)

### 1.1 Five-Tier Reference Architecture & Trust Boundaries

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ HLD-T1 · External Ingress, Anycast BGP & Global CTI Perimeter             │
│ Dual 100GbE FRR/OpenBGPD (AS65100) · RPKI RTR · Automated ASN/BGP Sweep   │
└───────────────────────────────────┬────────────────────────────────────────┘
                   [ Trust Boundary: GTSM TTL=255 + TCP-AO ]
┌───────────────────────────────────▼────────────────────────────────────────┐
│ HLD-T2 · Multi-OS Firewall HA, CARP/pfsync & MPLS / Overlay Fabric        │
│ OpenBSD PF CARP/pfsync + mpe(4)/ldpd · Linux eBPF/XDP · FreeBSD · NSX-T   │
│ Overlays: MPLS/SR-MPLS L3VPN · BGP EVPN + VXLAN · GENEVE TLV · SRv6 uSID  │
└───────────────────────────────────┬────────────────────────────────────────┘
                [ Trust Boundary: ML-DSA-65 mTLS + 1h SVIDs ]
┌───────────────────────────────────▼────────────────────────────────────────┐
│ HLD-T3 · Zero-Trust IAM/PAM, PQC Control Plane & HSM Custody              │
│ 3-Node Raft qg-pdp · 4-Tier qg-pki + Thales Luna HSM 7 · 2-of-3 PAM       │
└───────────────────────────────────┬────────────────────────────────────────┘
          [ Trust Boundary: Read-Only API / Passive TAP / OT Diode ]
┌───────────────────────────────────▼────────────────────────────────────────┐
│ HLD-T4 · Warranty-Safe Legacy Bridge, SOAR & SIEM Mediation Bus           │
│ Syslog-TLS / IPFIX / Optical TAP · ARTEX SOAR · Elastic/Splunk/Sentinel   │
└───────────────────────────────────┬────────────────────────────────────────┘
               [ Trust Boundary: TLS 1.3 + HSM KEK Wrapping ]
┌───────────────────────────────────▼────────────────────────────────────────┐
│ HLD-T5 · Dual Persistence, GraphQL API & WORM Evidence Locker             │
│ Firebase Firestore (Eight-Pillar Rules) · PostgreSQL 16 + Drizzle · WORM  │
└────────────────────────────────────────────────────────────────────────────┘
```

### 1.2 Non-Functional Requirements (NFRs) & Availability SLAs
- **Availability:** 99.995% edge ingress availability via Active-Active Anycast ECMP + CARP HA + SR-MPLS TI-LFA.
- **Failover Recovery (RTO):** < 50 ms SR-MPLS TI-LFA core fast reroute; 450 ms BFD edge drain; < 1.2 s stateful CARP + `pfsync(4)` failover; < 15 s deterministic EDL/RTBH rollback on legacy OEM appliances.
- **Data-Path Latency & Wattage:** 84 ns XDP early drop (42 Mpps/NIC), 0.42 ms hybrid `X25519MLKEM768` TLS 1.3 handshake, 0.27 W/Gbps inspection efficiency.
- **OEM Warranty Preservation:** Strictly `ZERO_VOID_COMPLIANT` (`appliance_kernel_modification: false`) for all legacy hardware under active vendor RMA/support.

---

## Part 2: Low-Level Design (LLD)

### 2.1 Network Segmentation, VLANs, Overlays & Ports Matrix

| Segment | VLAN / VNI / ASN | CIDR / IPv6 Block | Protocols & Ports | Transport Crypto / Auth | Fail-Safe Behavior |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Anycast BGP Underlay** | VLAN 100–102 / AS65100 | `10.250.0.0/24`, `fc00:aeg0::/48` | TCP/179 (TCP-AO), UDP/3784 (BFD 150ms) | RPKI RTR TLS (TCP/8283), GTSM TTL=255 | 3 missed BFD frames (450ms) withdraws ECMP VIP |
| **CARP + pfsync HA Link** | VLAN 4090 (Dedicated) | `172.31.254.0/29` | IP Proto 112 (CARP), IP Proto 240 (`pfsync`) | IPsec ESP AES-256-GCM transport | Standby promotes < 1.2s with full state table |
| **MPLS / SR-MPLS L3VPN Backbone** | SRGB `16000–23999` · `mpe0` / `rdomain 10` | `10.250.10.0/24` · Label `10042` | EtherType `0x8847` (MPLS), TCP/UDP 646 (`ldpd`), MP-BGP VPNv4 | IEEE 802.1AE MACsec + RFC 5925 TCP-AO | SR-MPLS TI-LFA reroutes < 50ms; untrusted edge drops external `0x8847` |
| **EVPN-VXLAN Fabric** | L3 VNI `10440` · L2 `20001–20400` | `10.40.0.0/16` · RT `65100:10440` | UDP/4789 (VXLAN), MP-BGP EVPN RT-2/RT-5 | IEEE 802.1AE MACsec (AES-256-GCM-XPN) | EVPN RT-5 prefix withdraw isolates tenant VRF |
| **GENEVE Security Overlay** | VNI `0x28c8` · TLV Class `0x0108` | `10.44.0.0/16` | UDP/6081 (Option-TLV Type `0x81`, `C=1`) | NSX Federation TLS 1.3 + TPM 2.0 | Fail-closed drop on unknown Critical TLV (RFC 8926 §3.5) |
| **SRv6 uSID Fabric** | uSID Block `fc00:aeg1::/32` | `fc00:aeg1:0100::/48` | IPv6 Next-Header 43 (SRH RFC 8754/8986) | WireGuard ML-KEM-1024 PSK (UDP/51820) | Atomic route swap to Drop-SID `vrftable 999` (< 50ms) |
| **Control Quorum & HSM** | VLAN 200 | `10.200.10.0/24` | TCP/443, TCP/1792 (NTLS), TCP/4222 (NATS) | `X25519MLKEM768` + `ML-DSA-65` mTLS | 180s local PEP policy cache survives Raft election |
| **Legacy OEM / OT Bridge** | VLAN 350 (Purdue L3.5) | `10.35.0.0/24` | TCP/6514 (Syslog-TLS), UDP/4739 (IPFIX) | TLS 1.3 mTLS + SNMPv3 AuthPriv | Optical TAP & diode enforce zero write-back |
| **SIEM & Persistence Tier** | VLAN 210 | `10.210.0.0/24` | TCP/9200, TCP/8088, TCP/5432 (PG16) | TLS 1.3 + SHA-256 JSON Seal + SLH-DSA | 72h NVMe encrypted ring buffer replays on outage |

### 2.2 Process, Kernel & Cryptographic Internals
- **`qg-pep`:** OpenBSD 7.6+ `pf(4)` + `CARP`/`pfsync(4)` + native MPLS `mpe(4)`/`ldpd(8)` (`pledge`/`unveil`) & Linux 6.8+ `xdp_cti_deny` 1M-entry pinned LRU BPF map (~192 MB RAM) with `mpls_router` and `0x8847` edge anti-spoofing.
- **`qg-pdp`:** 3-Node Raft OPA/Rego cluster evaluating 85,000 zero-trust posture decisions/sec (1.8 ms p99).
- **`qg-pki` & `qg-psk`:** Thales Luna Network HSM 7 HA (`PKCS#11 v3.0`, `CKA_EXTRACTABLE=FALSE`), `ML-DSA-65` (3,309 B) signatures, 300s out-of-band `ML-KEM-1024` WireGuard PSK rotation with `explicit_bzero()`.
- **`qg-audit`:** 60-second SHA-384 Merkle trees signed with FIPS 205 `SLH-DSA-SHA2-128s` (7,856 B) anchored to WORM Object Lock storage.

---

## Part 3: HLD → LLD Traceability Matrix

| HLD Tier | HLD Capability | LLD Reference | LLD Artifact | Verification Proof |
| :--- | :--- | :--- | :--- | :--- |
| **HLD-T1** | Anycast BGP & Automated ASN Origin Detection | `LLD-NET-01` | FRR/OpenBGPD AS65100 + `/api/live-security/asn-bgp` + RPKI RTR | Automated BGP Sweep Matrix & Interactive World Map Peer Arcs |
| **HLD-T2** | Multi-OS Firewall HA (CARP/pfsync) & MPLS / Overlay Micro-Segmentation | `LLD-DAT-02` | CARP/pfsync VLAN 4090 · MPLS/SR-MPLS (`mpe0`/`ldpd`/TI-LFA) · XDP 1M LRU · EVPN RT-5 · GENEVE TLV `0x0108` · SRv6 uSID | RFC 7348/8926 Wire Inspector & Matrix of Flows Compliance Verifier |
| **HLD-T3** | Zero-Trust IAM/PAM & PQC HSM Custody | `LLD-CTL-03` | `qg-pdp` Raft · Luna HSM 7 PKCS#11 v3.0 · 2-of-3 Break-Glass | Thales Luna HSM Matrix & IAM/PAM Audit Transcripts |
| **HLD-T4** | Warranty-Safe Legacy OEM & Next-Gen SIEM Ingestion | `LLD-MED-04` | Syslog-TLS 6514 · Optical TAP · Data-Diode · ECS/HEC/ASIM/QRadar JSON | SHA-256 SIEM JSON Compliance Receipt (`ZERO_VOID_COMPLIANT`) |
| **HLD-T5** | Dual Persistence & Statutory WORM Evidence Vault | `LLD-PER-05` | Firestore Eight-Pillar Rules + PostgreSQL 16 Drizzle + SLH-DSA Merkle | GraphQL SDL Playground & DORA/NIS2 Evidence Locker Hash |
