# Security Policy

## Supported Versions

Security fixes and dependency advisories are maintained on the primary `main` branch and latest tagged release of **AegisCore XDR**.

| Version / Branch | Supported | Notes |
| :--- | :--- | :--- |
| `main` (Current) | Yes | Active security updates, Firestore rule audits, and dependency patches |
| Previous tags | No | Upgrade to latest `main` release |

---

## Reporting a Vulnerability (Coordinated Vulnerability Disclosure)

We follow **ISO/IEC 29147** coordinated vulnerability disclosure practices.

**Do NOT disclose suspected security vulnerabilities in public GitHub Issues or Pull Requests.**

Instead, please report vulnerabilities privately via one of the following channels:
1. **GitHub Security Advisories** (Preferred): Navigate to the repository's **Security** tab and select **Report a vulnerability**.
2. **Direct Security Contact**: Email the repository maintainer with the subject `[SECURITY] AegisCore XDR — <Short Summary>`.

### What to Include
- Clear description of the vulnerability and affected component or file path.
- Step-by-step reproduction steps or minimal proof-of-concept.
- Potential security impact (e.g., auth bypass, Firestore rules escalation, XSS, SQL injection, secret leakage).
- Any suggested remediation or patch.

### Response Timeline
- **Acknowledgment**: Within 48 hours of receipt.
- **Triage & Severity Classification (CVSS v3.1)**: Within 5 business days.
- **Remediation Target**: Critical/High issues prioritized immediately; Medium/Low scheduled in the next release window.

---

## Architectural Security Guarantees

AegisCore XDR enforces the following baseline security controls:

1. **Strict Secret Isolation**: Server-side keys (`GEMINI_API_KEY`, PostgreSQL credentials, third-party secrets) reside exclusively in `server.ts` environment variables and are never bundled into the Vite browser bundle.
2. **Firestore Eight-Pillar Security Rules**: All Firestore collections defined in `firebase-blueprint.json` are governed by default-deny, authenticated, payload-validated rules in `firestore.rules` (see `security_spec.md`).
3. **Parameterized Database Access**: PostgreSQL 16 persistence via Drizzle ORM (`src/db/`) uses parameterized queries to prevent SQL injection.
4. **Cryptographic Integrity**: Firewall ruleset/volumetric audit exports, Matrix of Flows compliance attestations, DORA Register of Information (RoI) dumps, SIEM JSON compliance payloads, Cyber Insurance underwriting binders, and Full-Circle EPC dossiers generate deterministic **SHA-256** and **ECDSA-P256** integrity seals.
5. **15,000+ Multi-Tenant VRF & Residency Isolation**: Fleet topology audits enforce strict `VRF-1010..6060` / `VNI 10100..60600` zero cross-tenant leak invariants alongside pre-flight GDPR, RBI, FINMA, PIPL, and OFAC/EU sanctions egress controls.
6. **Defensive-Only Posture**: The platform contains zero offensive exploit delivery tooling.
