# Enterprise Cyber Assurance & Cyber Insurance Underwriting Guide

This guide documents AegisCore XDR’s research-backed **Cyber Assurance & Cyber Insurance Underwriting Hub** (`src/components/CyberInsuranceAssuranceHub.tsx`), designed to help CISOs, CFOs, General Counsel, and institutional boards qualify for tier-1 coverage, eliminate "attestation gap" claim denials, and unify continuous compliance evidence.

---

## 1. Top Enterprise Cyber Insurance Providers (2025–2026 Market Research)

| Carrier | AM Best / Financial Profile | Typical Capacity | Underwriting Model | Core Enterprise Strength |
| :--- | :--- | :--- | :--- | :--- |
| **Chubb** | A++ (Superior) | Up to $100M+ | Traditional Actuarial + Deep Engineering | Broadest multi-jurisdictional coverage wording and elite claims-paying history across BI and regulatory defense. |
| **Beazley** | A (Excellent) / Lloyd’s | Up to $50M+ | Lloyd’s Specialist + *Beazley Security* IR | Pioneer in standalone cyber; proprietary in-house incident response, ransomware negotiation, and LMA wording leadership. |
| **AXA XL** | A+ (Superior) | Up to $100M+ | Global Risk Engineering + Cloud Modeling | Best for Fortune 500 multinational master programs and seamless EU GDPR, DORA (2022/2554), and NIS2 alignment. |
| **Coalition** | A- to A+ (Swiss Re / Arch backed) | Up to $25M | **Active Insurance** (Continuous External Scan) | Combines insurance with real-time attack-surface monitoring, zero-day cure alerts, and dynamic posture-linked pricing. |
| **Travelers** | A++ (Superior) | Up to $50M | Commercial Underwriting + Pre-Breach Coaching | High renewal stability for mid-to-large commercial organizations with dedicated pre-breach risk control. |
| **Munich Re** | A+ (Superior) | $100M+ Towers / Reinsurance | Quantitative Cyber Catastrophe Modeling | Premier global cyber reinsurer structuring high-excess corporate towers, captives, and systemic risk programs. |

---

## 2. The Seven Mandatory Underwriting Controls (Preventing Attestation Gaps)

Carriers have transitioned from self-attested PDF questionnaires to **evidence-based underwriting** backed by external telemetry scans. A single "attestation gap" (e.g., checking "Yes" to 100% MFA or EDR while one legacy server lacks coverage) can trigger **material misrepresentation claim denial**.

AegisCore continuously audits and seals cryptographic proof for all seven underwriting mandates:

1. **UW-01 — Phishing-Resistant MFA (FIDO2 / WebAuthn Everywhere)**: Enforced across VPN/ZTNA, cloud email, privileged admin consoles, backup vaults, and firewall management (SMS/voice OTP rejected by tier-1 carriers).
2. **UW-02 — 100% EDR / XDR Coverage & 24/7 MDR Monitoring**: Verified live from `edrSensors` online state plus active `ransomwareCanaryShield` and `ptraceAntiInjection` prevention flags.
3. **UW-03 — Immutable (WORM) / Air-Gapped Backups & Quarterly Restore Tests**: 3-2-1-1-0 backup isolation separated from primary AD/IdP credentials with documented restoration RTO logs.
4. **UW-04 — Privileged Access Management (PAM) & JIT Vaulting**: Named admin accounts, zero standing privileges, four-eyes break-glass workflows, and session audit trails.
5. **UW-05 — Enforcing Perimeter Firewalls & ≤14-Day Critical CVE Patch SLA**: Verified live from `firewalls` multi-OS enforcement state plus CISA KEV vulnerability cross-referencing.
6. **UW-06 — DMARC (`p=reject`) Email Security & Trackable SAT / Phishing Drills**: Protects full Social Engineering Fraud (SEF) and Funds Transfer Fraud (FTF) sub-limits.
7. **UW-07 — Tested Incident Response Plan (IRP) & Cryptographic Chain of Custody**: Annual tabletop/TLPT execution paired with Ed25519 / SHA-256 forensic preservation.

---

## 3. Enterprise Cyber Assurance Frameworks & Continuous Control Monitoring (CCM)

Rather than preparing separate static screenshot binders for each audit and insurance renewal, AegisCore implements **Continuous Control Monitoring (CCM)**—collecting machine-verifiable proof once and mapping it across six global standards:

- **NIST CSF 2.0**: Elevates **Govern (GV)** alongside Identify, Protect, Detect, Respond, and Recover; acts as the executive "Rosetta Stone" for boards and underwriters.
- **ISO/IEC 27001:2022**: Auditable ISMS specification and Annex A technical/organizational control verification for global market access.
- **SOC 2 Type II**: Proves operational effectiveness over a rolling 6–12 month window, neutralizing underwriter skepticism around point-in-time audits.
- **Cyber Essentials Plus**: Independent hands-on technical verification of five foundational hygiene controls (firewalls, secure configuration, access control, malware protection, patching).
- **EU DORA (2022/2554)**: Mandatory financial-sector ICT risk governance, TLPT red-teaming, and third-party ICT registers directly rewarded by European insurers.
- **EU NIS2 & ANSSI RéCyF**: Supply-chain assurance, 24h early-warning readiness, and executive governance reducing personal director liability.

---

## 4. Navigating Lloyd’s LMA5567 / LMA5569 Cyber War Exclusions

Modern cyber policies incorporate Lloyd’s Market Association war and catastrophic systemic exclusions (e.g., **LMA5567A / LMA5569**). To defend valid claims against premature state-attribution denials or systemic-outage disputes, AegisCore supplies:

- **ASN & BGP Routing Origin Telemetry** (`ThreatIntelAsnLookupTool` + `ThreatIntelFeed`) for independent network attribution.
- **Ed25519 / SHA-256 Chain of Custody** (`LegalEvidenceVault` + `ForensicChainOfCustodyDashboard`) establishing tamper-proof incident timelines within minutes of detection.
- **Exportable SHA-256 Broker Underwriting Binder (`.json`) & CFO Renewal Brief (`.md`)** directly from the **Cyber Insurance & Assurance** console tab (`cyber_insurance`).
