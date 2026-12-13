# ANSSI Certified & Atempo Sovereign Backup and Clean-Room Restore Guide

This specification details AegisCore XDR’s sovereign backup and ransomware-recovery architecture (`src/components/AnssiBackupRestorePanel.tsx`), aligned with official **ANSSI** guidance (*« Les sauvegardes : recommandations de l'ANSSI »*), **SecNumCloud v3.2**, **CSPN**, **ANSSI Qualification Renforcée**, and the European **Atempo** data protection suite.

---

## 1. Core ANSSI Architectural Principles (3-2-1-1-0 + Cloisonnement)

1. **ANSSI 3-2-1-1-0 Topology**:
   - **3** copies of critical data (production + two distinct backup copies).
   - **2** independent storage media technologies (local NVMe/XFS + sovereign S3 Object Lock or LTO-9 tape).
   - **1** geographically off-site copy hosted on an **ANSSI SecNumCloud 3.2** qualified platform.
   - **1** **physically offline (air-gapped LTO-9 tape)** OR strictly **WORM Compliance-Mode** copy (*Governance Mode is rejected because compromised privileged admins can shorten or bypass retention locks*).
   - **0** errors verified via documented monthly **Isolated Clean-Room Sandbox** restoration drills.
2. **Strict Out-of-Domain Partitioning (*Cloisonnement*)**:
   - Backup servers, proxies, and media managers are **never joined to the production Active Directory forest**.
   - Managed exclusively via a dedicated out-of-band administration VLAN (`VLAN 409`), hardened bastion, hardware FIDO2 MFA, and **Stormshield SNS (CSPN)** allow-list firewalling.

---

## 2. Atempo Sovereign Data Protection Suite (Tina · Miria · Lina)

Atempo is a French sovereign software leader, active **Hexatrust** member, holder of the **France Cybersecurity** label, and certified **« Utilisé par les Armées françaises »** (Used by the French Armed Forces):

| Product | Primary Protection Scope | Key Resilience & Recovery Capabilities |
| :--- | :--- | :--- |
| **Atempo Tina** | Physical/virtual servers (VMware, Proxmox, OpenStack), PostgreSQL/Oracle/SQL/SAP HANA, Microsoft 365, Active Directory | **System Recovery Agents (SRA)** for ex-nihilo AD forest recovery, 3-click **Express Restart**, WORM Compliance-Mode S3, and physically offline **LTO-9 air-gapped tape** vaulting. |
| **Atempo Miria** | Petabyte-scale unstructured NAS, HPC, and AI data lakes | High-throughput immutable backup, archiving, and migration directly into **SecNumCloud 3.2** object storage (**3DS OUTSCALE**, **Cloud Temple**, **OVHcloud**). |
| **Atempo Lina** | Enterprise laptops, remote workstations, and C-Suite VIP endpoints | Continuous real-time data protection (CDP) with rapid bare-metal and point-in-time ransomware rollback. |

---

## 3. Sovereign Cloud & ANSSI-Certified Cryptographic Ecosystem

- **SecNumCloud 3.2 Qualified Sovereign Clouds** (immune to extra-territorial laws such as the U.S. CLOUD Act):
  - **3DS OUTSCALE** (Dassault Systèmes) — Sovereign S3 Object Lock (Compliance Mode) & clean-room DR enclaves.
  - **Cloud Temple** — SecNumCloud 3.2 + HDS dual-qualified isolated PRA/PCA hosting.
  - **OVHcloud Hosted Private Cloud (SecNumCloud)** — Geo-redundant sovereign archive targets over isolated vRack.
- **ANSSI CSPN & Reinforced-Qualification Cryptography**:
  - **Eviden Trustway Proteccio** (ANSSI *Qualification Renforcée* HSM partnered natively with Atempo) & **Thales Luna HSM 7** (FIPS 140-3 Level 3) for sovereign root backup key wrapping.
  - **Prim’X ZoneCentral / Cryhod** (ANSSI CSPN / Common Criteria EAL3+ / EU Restricted) for zero-knowledge client-side encryption prior to off-site replication.
  - **Veeam Hardened Linux Repository** (ANSSI BP-028 hardened Linux + XFS `chattr +i`) for sub-15-minute local Tier-1 RTO.

---

## 4. Isolated Clean-Room Restore & Active Directory Tier-0 Ex-Nihilo Recovery

Before reconnecting restored workloads to production, AegisCore enforces a 5-stage Clean-Room Restore drill (`VLAN 999` Air-Gap):
1. Verify SHA-256 snapshot integrity and S3 Object Lock `COMPLIANCE` status.
2. Unwrap backup encryption keys via **Eviden Trustway Proteccio / Thales HSM 7** and **Prim’X CSPN**.
3. Scan restored OS/VM images offline with **YARA + EDR kernel inspection** to guarantee zero latent ransomware or web-shell persistence.
4. Execute **Active Directory Tier-0 Forest Recovery** (Atempo Tina SRA authoritative PDC Emulator rebuild, metadata cleanup, and double **KRBTGT** rotation).
5. Export a **SHA-256 Sealed ANSSI PRA/PCA Restore Proof (`.json`)** directly accepted by **NIS2 / DORA** auditors and **Cyber Insurance** underwriters (`UW-03`).
