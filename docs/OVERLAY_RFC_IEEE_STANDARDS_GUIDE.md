# AegisCore XDR — Multi-Tenant Overlay RFC & IEEE Standards Engineering Guide

This guide documents the normative **IETF RFC** and **IEEE 802 / 1588** specifications implemented across AegisCore XDR's interactive overlay graphics, VXLAN/GENEVE multi-tenancy workbench, and SOC hardening rules.

---

## 1. Interactive Workbench Components

All interactive diagrams and inspectors live under the **Multi-Tenant Overlay Guide** view (`src/components/VxlanGeneveMultiTenancyGuide.tsx`) and are reachable in one click from the SOC Overview header (`VXLAN & GENEVE [RFC 7348·8926]`):

- **`VxlanGeneveRfcDiagrams.tsx`**:
  - 32-bit word-aligned SVG protocol schematics for **IETF RFC 7348 §5 (VXLAN)** and **IETF RFC 8926 §3.4–§3.5 (GENEVE)** with click-to-inspect bit-field definitions and SVG vector export.
  - **Wire Stack & MTU Overhead Calculator** comparing IPv4 (20B) vs. IPv6 (40B), optional IEEE 802.1Q outer tagging (+4B), optional ML-KEM-1024 PQC underlay wrapping (+32B), and GENEVE variable TLV length (`Opt Len × 4B`).
  - **Detailed RFC 7348 §5 Full-Frame Packet Header Breakdown** with exact byte offsets, live 64-bit VXLAN header hex preview (`08 00 00 00 | <24b VNI> 00`), and **BUM Replication Architecture Comparison** (RFC 7348 §4.2 IP Multicast vs. Head-End Replication vs. RFC 8365 BGP EVPN ARP Suppression).
- **`GeneveTlvNegotiationInspector.tsx`**:
  - Interactive **RFC 8926 §3.5 Option-TLV Negotiation Engine** evaluating egress NVE peer capabilities (`VMware NSX-T 4.2`, `Cilium eBPF / OVN`, `AWS GWLB / Inline NGFW`, `Legacy ASIC VTEP`).
  - Live enforcement of RFC 8926 §3.5 fail-closed rules: `ACCEPTED`, `SKIPPED_OPTIONAL` (unrecognized `C=0`), `DROP_CRITICAL_UNKNOWN` (unrecognized `C=1` MUST DROP), and `DROP_OPT_LEN_OVERFLOW` (exceeding peer `maxOptLenBytes` or RFC 252B cap).
  - Includes a **Custom TLV Option Composer** (16-bit Option Class, 7-bit Type, Critical `C`-bit, 5-bit 4-byte Length words, Hex Data), live 32-bit word hex dump, and **JSON TLV Manifest export**.
- **`OverlayRfcIeeeStandardsMatrix.tsx`**:
  - Searchable, filterable normative catalog of **26 specifications** (**17 IETF RFCs** + **9 IEEE 802 / 1588 standards**) across 4 architectural planes with SOC firewall enforcement guidance and formula-safe CSV export.

---

## 2. VXLAN Wire Encapsulation (IETF RFC 7348 §5)

VXLAN encapsulates an unmodified inner Layer-2 Ethernet frame (minus inner FCS) inside an outer UDP/IP datagram using IANA destination port **`4789` (`0x12B5`)**.

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|R|R|R|R|I|R|R|R|            Reserved (24 bits = 0)             |  Word 0 (Flags 0x08)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         VXLAN Network Identifier (VNI, 24 bits) |  Reserved   |  Word 1 (VNI + 0x00)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Byte Offset & MTU Overhead Matrix (RFC 7348)

| Layer | IPv4 Underlay | IPv6 Underlay | Notes & Normative Rule |
| :--- | :---: | :---: | :--- |
| **Outer Ethernet II** | 14 B (+4 B if 802.1Q) | 14 B (+4 B if 802.1Q) | IEEE 802.3; EtherType `0x0800` (IPv4) / `0x86DD` (IPv6) |
| **Outer IP Header** | 20 B | 40 B | Proto `17` (UDP); set `DF=1` to avoid silent fragmentation |
| **Outer UDP Header** | 8 B | 8 B | Src Port = Inner 5-tuple ECMP hash (`49152–65535`); Dst Port = `4789` |
| **VXLAN Header** | 8 B | 8 B | Fixed 64-bit: `I=1` (`0x08`), 24-bit VNI (`16,777,216` segments) |
| **Total Overhead (Plain)** | **50 B** (54 B w/ 802.1Q) | **70 B** (74 B w/ 802.1Q) | Standard 1500B inner MTU → `1450B` (IPv4) / `1430B` (IPv6) |
| **With PQC Underlay (+32B)** | **82 B** | **102 B** | ML-KEM-1024 + AEAD underlay wrapper; use 9000B Jumbo MTU |

### BUM Replication Modes

1. **RFC 8365 MP-BGP EVPN (Recommended)**: Eliminates flood-and-learn via EVPN Route Type-2 (MAC/IP) with local Proxy-ARP/ND suppression, Type-3 (IMET), and Type-5 (IP Prefix).
2. **Head-End Replication (HER)**: Ingress VTEP sends unicast UDP/4789 copies to peer VTEPs on multicast-free cloud/DCI fabrics.
3. **RFC 7348 §4.1–§4.2 IP Multicast (Legacy)**: Maps each VNI to an underlay PIM-SM multicast group; avoid on regulated fabrics due to ARP/broadcast storm amplification.

---

## 3. GENEVE Wire Format & TLV Negotiation (IETF RFC 8926)

GENEVE (UDP destination port **`6081` / `0x17C1`**) decouples overlay encapsulation from Ethernet-only payloads and adds variable-length 4-byte-aligned **TLV Options** (`0` to `252` bytes total).

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Ver|  Opt Len  |O|C|    Rsvd.  |          Protocol Type        |  Base Word 0
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        Virtual Network Identifier (VNI, 24b)  |    Reserved   |  Base Word 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Option Class (16b)   |C|  Type (7b)  |R|R|R| Len(5b) |  TLV Header (4B)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                Variable Option Data (Len * 4 Bytes)           |  0..124 Bytes
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Mandatory RFC 8926 §3.4 & §3.5 Receiver Rules

- **Version (`Ver`)**: MUST be `0`. Receivers encountering an unknown version MUST silently drop the packet.
- **Options Length (`Opt Len`)**: 6-bit unsigned integer counting total TLV option length in 4-byte multiples (`0..63` → `0..252` bytes).
- **OAM Flag (`O`)**: `O=1` marks a control/telemetry OAM packet that MUST NOT be forwarded to tenant VMs or pods.
- **Critical Flag (`C`)**: Base header `C=1` indicates at least one TLV option has its MSB critical bit set. If an egress NVE encounters an unrecognized TLV with **`C=1`**, it **MUST DROP** the packet (fail-closed Zero Trust enforcement for NSX Security Group tags or SPIFFE digests). Unrecognized **`C=0`** TLVs are safely skipped using `Len × 4`.
- **Protocol Type**: Standard IEEE EtherType (`0x6558` Transparent Ethernet Bridging, `0x0800` Direct IPv4, `0x86DD` Direct IPv6, `0x8847` MPLS).

---

## 4. Normative IETF RFC & IEEE Standards Matrix (26 Specifications)

### A. Overlay Data Plane (IETF RFCs)

| Standard | Title & Scope | Wire / Port / Mechanism | AegisCore SOC Control |
| :--- | :--- | :--- | :--- |
| **RFC 7348** | VXLAN (Virtual eXtensible LAN) | UDP `4789` · 24-bit VNI · Fixed 8B | Block UDP/4789 on tenant access ports; validate `I=1` |
| **RFC 8926** | GENEVE (Generic Network Virtualization Encapsulation) | UDP `6081` · Variable TLVs (≤252B) | Enforce fail-closed `C=1` TLV drop & trap `O=1` OAM |
| **RFC 8927** | GENEVE Option-TLV Allocation & YANG Registry | IANA 16-bit Option Class | Restrict accepted Option Classes to signed enterprise namespaces |
| **RFC 7637** | NVGRE (Network Virtualization Using GRE) | IP Proto `47` · 24-bit VSID | Legacy migration reference; lacks native UDP ECMP entropy |
| **RFC 8300** | NSH (Network Service Header) | EtherType `0x894F` · SPI/SI | Inline NGFW/IDS/DLP service-function chaining verification |
| **RFC 8986** | SRv6 Network Programming | IPv6 SRH (`Routing Type 4`) | Sovereign multi-region path steering & HMAC TLV verification |
| **RFC 6935 / 6936** | IPv6 UDP Zero-Checksum Applicability | IPv6 UDP `Checksum=0x0000` | Allow only on hardware-integrity-protected (802.1AE) fabrics |
| **RFC 8200 / 8201** | IPv6 Base Specification & Path MTU Discovery | IPv6 40B · ICMPv6 PTB | Enforce 9000B Jumbo MTU + permit ICMPv6 Type 2 PTB |

### B. Control Plane & Underlay Routing (IETF RFCs)

| Standard | Title & Scope | Wire / Port / Mechanism | AegisCore SOC Control |
| :--- | :--- | :--- | :--- |
| **RFC 7432** | BGP MPLS-Based Ethernet VPN (EVPN) | MP-BGP TCP `179` · Type-1..4 | Authenticate BGP peers (TCP-AO / MD5); enforce MAC-move damping |
| **RFC 8365** | Network Virtualization Overlay (NVO) Using EVPN | EVPN over VXLAN / GENEVE | Mandatory ARP/ND suppression; zero data-plane flood-and-learn |
| **RFC 9135 / 9136** | EVPN Integrated Routing & Bridging (IRB) + Type-5 | Symmetric IRB · L3VNI + Type-5 | Strict per-tenant Route Target (RT) import/export isolation |
| **RFC 5880 / 8971** | BFD & BFD for VXLAN Management VNI | UDP `3784/4784` · VNI `1` | Sub-50ms VTEP failure detection isolated to management VNI |
| **RFC 6811 / 8205 / 5082** | RPKI Origin Validation, BGPsec & GTSM | RPKI-RTR · TTL `255` | Prevent DCI BGP route hijacking and multi-hop spoofed TCP resets |
| **RFC 7938** | Use of BGP for Routing in Large-Scale Data Centers | eBGP Clos Spine-Leaf | Deterministic ECMP underlay without IGP flooding domains |

### C. Underlay Encryption & Post-Quantum Cryptography (IETF RFCs)

| Standard | Title & Scope | Wire / Port / Mechanism | AegisCore SOC Control |
| :--- | :--- | :--- | :--- |
| **RFC 4303 / 7296** | IPsec ESP & IKEv2 Tunnel Mode | IP Proto `50` · UDP `500/4500` | Encrypts VXLAN/GENEVE across WAN & multi-cloud underlays |
| **RFC 9370** | Multiple Key Exchanges in IKEv2 (Hybrid PQC) | IKEv2 + NIST FIPS 203 ML-KEM | Defends against Harvest-Now-Decrypt-Later across sovereign DCIs |
| **RFC 8446** | TLS 1.3 Mutual Authentication (mTLS) | TCP `443` · SPIFFE X.509 | Protects SDN controller, EVPN RR telemetry & HSM custody planes |

### D. IEEE 802 & 1588 Layer-1/Layer-2 Fabric Standards

| Standard | Title & Scope | EtherType / Mechanism | AegisCore SOC Control |
| :--- | :--- | :--- | :--- |
| **IEEE 802.1Q** | Bridges & Bridged Networks (VLANs) | `0x8100` · 12-bit VID (4,094) | Terminate VLANs at ToR Leaf; map cleanly to 24-bit VNIs |
| **IEEE 802.1ad** | Provider Bridges (QinQ Double Tagging) | S-TAG `0x88A8` + C-TAG `0x8100` | Strip carrier S-TAG at border leaf to prevent double-tag hopping |
| **IEEE 802.1AE** | MACsec (AES-256-GCM-XPN) | `0x88E5` · +32B Overhead | Wire-speed L2 link encryption over spine-leaf & DWDM dark fiber |
| **IEEE 802.1X** | Port-Based NAC & MKA Key Agreement | EAPOL `0x888E` · MKA | Cryptographic port admission & automated MACsec SAK rotation |
| **IEEE 802.1AX** | Link Aggregation (LACP / EVPN ESI-LAG) | Slow Protocols `0x8809` | All-active dual-leaf multi-homing with EVPN split-horizon |
| **IEEE 802.1Qbb / Qaz** | Data Center Bridging (PFC & ETS) | L2 Lossless CoS / ECN | Prevents head-of-line packet drops on storage & AI RDMA overlays |
| **IEEE 802.1AB** | Link Layer Discovery Protocol (LLDP) | `0x88CC` | Disable LLDP on tenant ports to prevent fabric topology leakage |
| **IEEE 802.3bs / ck / df** | 200G / 400G / 800GbE Optical Ethernet | PAM4 Optical PHY / FEC | High-density spine-leaf & DWDM coherent optical DCI transport |
| **IEEE 1588v2** | Precision Time Protocol (PTP) | UDP `319/320` · `0x88F7` | Sub-microsecond clock sync for GENEVE INT-MD & forensic logs |

---

## 5. Sovereign Compliance Mapping

This overlay architecture directly satisfies multi-tenant network isolation, cryptographic protection in transit, and auditability mandates across:
- **SecNumCloud / ISO 27001 / ISO 27005 / EBIOS-RM**: Hard L1/L2 separation (DWDM + MACsec + 24-bit VNI) paired with fail-closed GENEVE `C=1` ZTNA policy enforcement.
- **DORA & NIS2 / LPM**: Sub-50ms optical/BFD failover, BGP RPKI/GTSM routing hygiene, and immutable PTP-synchronized forensic telemetry.
- **HDS & HIPAA**: Mandatory underlay encryption (IPsec / WireGuard + ML-KEM-1024) ensuring zero cleartext PHI/ePHI transit across shared infrastructure.
