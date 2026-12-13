# Contributing to AegisCore XDR

Thank you for your interest in contributing to **AegisCore XDR & Unified Multi-OS Firewall Command Center**. We welcome defensive engineering improvements, compliance mappings, telemetry parsers, documentation refinements, and bug fixes.

---

## Scope & Defensive Security Principle

AegisCore XDR is strictly a **defensive cybersecurity, compliance, and infrastructure-assurance platform**. Contributions must adhere to the following principles:

- **Defensive Only**: Rule synthesis, Red/Purple Team emulation views, and SOAR playbooks must remain strictly educational, diagnostic, or defensive. Do not submit offensive exploit payloads or unauthorized active-scanning utilities.
- **Zero-Void OEM Warranty Safety**: Integrations targeting OEM-warranted legacy infrastructure (Cisco, Fortinet, Juniper, SCADA/PLC, Thales HSM) must use passive optical TAPs, read-only SNMPv3/syslog/netflow collectors, or vendor-approved APIs.
- **No Hardcoded Secrets**: Never commit API keys, database passwords, OAuth client secrets, or private certificates. Keep server secrets exclusively in `.env` (documented in `.env.example`) and never expose secrets via `VITE_*` variables.

---

## Local Development Setup

### Prerequisites
- **Node.js 20+** and **npm** (or **Bun**)
- **Docker** (optional, for local PostgreSQL 16 via `docker-compose.postgres.yml`)

### Quickstart
```bash
# 1. Clone and install dependencies
make install

# 2. Configure environment variables
cp .env.example .env

# 3. (Optional) Start local PostgreSQL 16 and initialize schema
make db-docker-up
make db-sql-init

# 4. Run development server (Express + Vite on port 3000)
make dev
```

---

## Verification Checklist Before Opening a PR

Run all checks locally before pushing your branch:

```bash
# TypeScript static type-checking
npm run lint

# Production Vite build
npm run build

# Validate Firestore security rules (if firestore.rules changed)
make lint-rules
```

---

## Pull Request Workflow

1. Fork the repository and create a descriptive branch from `main` (e.g., `feat/evpn-route-type5-parser`, `fix/rpki-roa-tooltip`, `docs/epc-fidic-update`).
2. Keep changes focused and modular. Follow existing TypeScript strict typing and Tailwind CSS v4 styling conventions (no inline CSS files).
3. Update relevant documentation in `/docs/` and `/README.md` whenever adding a console module, compliance standard, or schema field.
4. Fill out the [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md) completely, including verification results and security/warranty impact notes.

---

## Reporting Vulnerabilities

Please **do not** open public GitHub issues for security vulnerabilities. Follow our coordinated disclosure instructions in [SECURITY.md](SECURITY.md).
