## Summary

<!-- Briefly describe what this pull request changes and why. -->

## Linked Issue(s)

Closes #

## Type of Change

- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] New feature / SOC module / visualization
- [ ] Compliance, Cyber Assurance, Insurance, or EPC governance update
- [ ] Security hardening (Firestore rules, SQL schema, authentication, PQC)
- [ ] Documentation update (`README.md`, `docs/*.md`, `ARCHITECTURE.md`)

## Verification

- [ ] `npm run lint` (`tsc --noEmit`) passes with 0 errors
- [ ] `npm run build` completes cleanly
- [ ] `make lint-rules` passes (if `firestore.rules` was modified)
- [ ] Verified in both Dark Mode and SOC Light Mode (if UI was modified)

## Security & Warranty-Safe Compliance Checklist

- [ ] No hardcoded API keys, database credentials, or secrets (`VITE_*` free of secrets)
- [ ] Changes adhere to strictly defensive cybersecurity scope
- [ ] Legacy OEM-warranted integrations remain passive / non-intrusive (`ZERO_VOID_COMPLIANT`)
- [ ] Relevant documentation (`README.md`, `CHANGELOG.md`, `docs/`) updated where applicable
