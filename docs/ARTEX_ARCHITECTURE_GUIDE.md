# ARTEX Defensive Security Framework & Sovereign Architecture Guide

## 1. Purpose & Defensive Scope

AegisCore XDR integrates a **strictly defensive** ARTEX Security Framework control plane designed to counter machine-speed automated reconnaissance, credential harvesting, fileless memory execution, C2 beaconing, BGP prefix hijacking, and cryptographic key-custody tampering.

> **Security Boundary:** AegisCore does **not** embed or execute offensive ARTEX agent modules. All ARTEX-mapped components perform passive telemetry correlation, configuration gap auditing, and defensive SOAR containment.

---

## 2. ARTEX Defensive Control Primitives (`ARTEX-DC-01` – `ARTEX-DC-06`)

| Primitive ID | Category | Sovereign Target | Primary AegisCore Enforcement Layers | Automated Containment SLA |
| :--- | :--- | :---: | :--- | :---: |
| **ARTEX-DC-01** | Boundary Defense (Recon & Burst Throttling) | **95%** | OpenBSD PF (`<bruteforce>`), FreeBSD IPFW Dummynet, Linux eBPF XDP | `1.0s – 1.9s` |
| **ARTEX-DC-02** | Runtime Containment (Kernel & Memory Integrity) | **96%** | AegisCore eBPF LSM (`memfd_create` / `ptrace` deny), Linux Yama/IMA, Kernel YARA | `1.5s – 1.6s` |
| **ARTEX-DC-03** | Internal Segmentation (Egress & C2 Isolation) | **94%** | Palo Alto PA-5450 DAG, FortiGate STIX EDL, Sovereign Unbound RPZ Sinkhole | `2.6s – 3.8s` |
| **ARTEX-DC-04** | Cryptographic Custody (HSM & Root Key Isolation) | **96–98%** | Thales Luna Network HSM 7 HA Cluster (`EU-PQC-HA01`), VLAN-9 NTLS ACL, ML-KEM-1024 | `3.1s – 4.2s` |
| **ARTEX-DC-05** | Identity & ZTNA (Ephemeral Credentials) | **92%** | ML-KEM-768 ZTNA Tunnels, Continuous Device Posture Broker, 15m SPIFFE/SPIRE SVIDs | `2.5s – 2.6s` |
| **ARTEX-DC-06** | Routing Integrity (BGP / RPKI Trust Guard) | **95%** | Regional APAC/EMEA/AMER RPKI Validators, Upstream `RPKI-STRICT` Route-Maps, TCP-AO | `2.2s – 5.0s` |

---

## 3. Real-Time Coverage Delta & Drill-Down Audit Architecture

The **ARTEX Security Framework Gap-Analysis Overlay** (`src/components/ArtexGapAnalysisOverlayD3.tsx`) continuously calculates a node-level and fleet-level **Coverage Delta**:

$$\text{Coverage Delta} = \text{Observed Fleet Enforcement (\%)} - \text{Required ARTEX Primitive Target (\%)}$$

- **Firewall Rule Evaluation**: Inspects `activeRulesCount`, `status` (`enforcing` vs. `monitoring`/`degraded`), `activeDynamicTables` (`<bruteforce>`, `@c2_blacklist`, `DAG-Quarantine-AI`, `ThreatFeed-External-STIX`), and live `configPreview` directives (including RPKI route-maps and TLS inspection).
- **EDR Policy Evaluation**: Inspects all five `EdrPreventionPolicy` flags (`blockMemfdExecution`, `ptraceAntiInjection`, `autoQuarantineOnHighScore`, `ransomwareCanaryShield`, `blockUnsignedBinaries`), unremediated `fimEvents`, and live `anomalyScore`.
- **System Settings Drill-Down**: Clicking any vertex on the D3.js radar chart opens the **Coverage Delta Drill-Down Drawer**, itemizing missing or misconfigured **Firewall Rules**, **EDR Policies**, and **System Settings** (e.g., `sysctl` SYN cookies, `kernel.yama.ptrace_scope`, Thales Luna partition policy 15, NTP stratum-1 clock skew, SPIFFE SVID TTL, and RPKI RTR refresh cadence).

---

## 4. Operational Topology Tiers & Mitigation Playbook Mapping

The D3.js **ARTEX Operational Topology Map** (`src/components/ArtexOperationalTopologyMapD3.tsx`) maps real-time node-to-node coverage across four enforcement tiers:

1. **Tier 0 — Perimeter Ingress**: OpenBSD PF and Palo Alto PA-5450 demarcation gateways (`PB-SOAR-02`, `PB-ARTEX-06`).
2. **Tier 1 — Core & Segmentation**: FreeBSD IPFW, Linux nftables/eBPF XDP, and FortiGate DC inspection routers (`PB-SOAR-01`).
3. **Tier 2 — EDR Workload Hosts**: Kernel eBPF LSM, Capsicum, and Landlock endpoints (`PB-SOAR-03`).
4. **Tier 3 — Sovereign HSM & ZTNA Trust**: Thales Luna HSM 7 Primary/Standby (`luna-hsm7-eu-vault01`, `luna-hsm7-ha-standby02`) and ML-KEM-768 ZTNA Policy Broker (`PB-ARTEX-04`, `PB-ARTEX-05`).

Nodes with incomplete defensive coverage are flagged **Red (`Gap`)**; compliant nodes are flagged **Emerald (`Full Coverage`)**. Hovering any node surfaces its live delta and immediate automated mitigation playbook recommendation.

---

## 5. SOAR Playbook Repository & Automated Efficacy Ranking

In the **AI Agent SOAR Center** (`src/components/ArtexPlaybookRepository.tsx`), every SOAR playbook is classified by ARTEX category (**Boundary Defense**, **Internal Segmentation**, **Runtime Containment**, **Cryptographic Custody**) and dynamically ranked by its **Automated Efficacy Score**:

$$\text{Efficacy Score} = 0.50 \times \text{Telemetry Signal Alignment} + 0.25 \times \text{Containment SLA Speed} + 0.25 \times \text{Fleet Enforcement Readiness}$$

This ensures SOC operators always see the highest-impact automated containment playbook at Rank `#1` as incident telemetry shifts in real time.
