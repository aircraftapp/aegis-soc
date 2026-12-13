# AegisCore Full-Circle EPC (360°) Turnkey Delivery Specification

This specification documents AegisCore XDR’s **Full-Circle EPC Hub** (`src/components/FullCircleEpcHub.tsx`), extending traditional Engineering, Procurement, and Construction (EPC) into a **closed-loop 8-phase sovereign lifecycle** covering commissioning, 24/7 XDR operations, continuous cyber assurance/insurance, and NIST SP 800-88 circular decommissioning back into Phase 1 engineering.

---

## 1. The 8-Phase Closed-Loop Full-Circle EPC Model

| Phase | Domain | Core Activities | FIDIC Contractual Gate | Primary Console Module |
| :--- | :--- | :--- | :--- | :--- |
| **01** | **Feasibility (FEL-1/2)** | Sovereign jurisdiction vetting, TARA / Purdue zoning, ECA bankability, pre-underwriting cyber insurance alignment, Scope-3 carbon targets | Notice to Proceed (NTP) | `billing` |
| **02** | **Detail Engineering** | 5-Tier HLD & LLD blueprints, VXLAN (RFC 7348) / GENEVE (RFC 8926) / EVPN fabrics, ML-KEM-1024 PQC, zero-void legacy OEM warranty design | Issued for Construction (IFC) | `architecture` |
| **03** | **Sovereign Procurement** | Vendor-neutral RFP/BoQ, CycloneDX/SPDX SBOM vetting, TPM 2.0 PCR0/7 factory hash attestation, multi-year OEM warranty & 4h hot-spare SLAs | Equipment Delivery & Hash Clearance | `hardware_audit` |
| **04** | **Construction & FAT** | Dual-path power/cooling/dark fiber, Multi-OS firewall & NSX-T/eBPF provisioning, Thales HSM 7 ceremony, witnessed Factory Acceptance Test | Mechanical Completion & FAT | `firewalls` |
| **05** | **Commissioning & SAT** | <50ms HA/BGP failover load tests, DORA Art. 26 TLPT Red-Team adversary emulation, SIEM/XDR ingestion & WORM backup restore validation | Provisional Acceptance (PAC) | `red_team` |
| **06** | **Handover, O&M & XDR** | 24/7 MDR/XDR operations, FIDO2 MFA + JIT PAM enforcement, automated ASN/BGP sweeps, ≤14-day CISA KEV patching, Six Sigma SLA runbooks | Defect Notification Period (DNP) | `soar` |
| **07** | **Continuous Assurance** | Zero attestation-gap CCM across 7 insurance controls, NIST CSF 2.0 / ISO 27001 / SOC 2 / DORA / NIS2 convergence, Ed25519 Chain of Custody | Final Acceptance (FAC) & Renewal | `cyber_insurance` |
| **08** | **Circular Refresh → P1** | 18-month EOL/EOS forecasting, NIST SP 800-88 cryptographic media sanitization, WEEE hardware recovery, telemetry feedback into next-gen FEL-1 | Circular Repowering & FEL-1 Loop | `green_dc` |

---

## 2. Supported Turnkey Program Blueprints

1. **Sovereign Tier-IV AI & Cyber Datacenter (50 MW)** — FIDIC Silver Book ($480M CAPEX, 14% Cyber Scope, 24 Months, PUE 1.16, 92% Circular Recovery, $100M Cyber Insurance Tower).
2. **Subsea Fiber Landing Station & 5G SA Carrier Core** — FIDIC Yellow Book ($215M CAPEX, 18% Cyber Scope, 18 Months, PUE 1.22, 89% Circular Recovery, $50M Cyber Insurance Tower).
3. **Critical Energy Grid & Nuclear SMR OT/ICS Substation** — EPCM + Sovereign Cyber Wrap ($640M CAPEX, 11% Cyber Scope, 36 Months, IEC 62443 / NERC CIP, 94% Circular Recovery).
4. **Smart Maritime Port & Autonomous Logistics Corridor** — PPP / Concession Turnkey EPC ($310M CAPEX, 13% Cyber Scope, 22 Months, IMO MSC-FAL.1 / NIS2, 90% Circular Recovery).

---

## 3. Commercial Milestones & Cryptographic Exports

The workspace binds every **FIDIC CAPEX payment tranche (`M1`–`M6`)** to both physical construction triggers and verifiable cybersecurity/insurance covenants (bridging Construction All Risks `CAR/EAR` coverage directly into operational Cyber Insurance at PAC Take-Over). Operators can export a **SHA-256 sealed Full-Circle EPC Master Dossier (`.json`)** and an **Executive Turnkey Charter (`.md`)** directly from the console.
