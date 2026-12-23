# AegisCore Firestore Security Specification (Phase 0 — Payload-First TDD)

## 1. Data Invariants
1. **Default-Deny Catch-All**: Every path not explicitly matched is denied for all read and write operations.
2. **Verified Identity Mandate**: All write operations require `request.auth != null && request.auth.token.email_verified == true`.
3. **Zero Privilege Escalation**: Users creating `/users/{userId}` can only set `role == 'operator'`; `role` is immutable by non-admins. Admin access requires `email_verified == true && request.auth.token.email == 'umoorjani.msv@gmail.com'` or an explicit `/admins/{uid}` document.
4. **Strict Ownership & PII Isolation**: `/users/{userId}`, `/socConfigurations/{userId}`, `/complianceAuditLogs/{logId}`, `/doraEvidenceArchives/{archiveId}`, `/partnerInquiries/{inquiryId}`, `/procurementOrders/{orderId}`, `/threatIntelExports/{exportId}`, and `/asnBgpLookups/{lookupId}` never allow blanket `isSignedIn()` reads or client-delegated list queries. Every `list` rule evaluates `resource.data.ownerId == request.auth.uid || isBootstrapAdmin()`.
5. **Append-Only Audit Integrity**: `/complianceAuditLogs/{logId}`, `/procurementOrders/{orderId}`, `/threatIntelExports/{exportId}`, and `/asnBgpLookups/{lookupId}` cannot be updated once created, preserving DORA, NIS2, and PCI-DSS financial/telemetry immutability.
6. **Terminal Regulatory Lock**: Once a `/doraEvidenceArchives/{archiveId}` reaches `status == 'SUBMITTED_REGULATOR'`, non-admin updates are permanently blocked.
7. **Server-Enforced Temporal Integrity**: All `createdAt` and `updatedAt` fields must strictly equal `request.time`.
8. **Path ID & Payload Boundary Hardening**: Every single-document operation validates `isValidId(docId)` (`^[a-zA-Z0-9_\-]+$`, `<= 128` chars), and every string/list enforces strict `.size()` caps.

## 2. The "Dirty Dozen" Attack Payloads (All Must Return PERMISSION_DENIED)
1. **Unauthenticated Read**: `GET /complianceAuditLogs/AUD-1` with `auth = null`.
2. **Unverified Email Write**: `CREATE /complianceAuditLogs/AUD-2` with `email_verified = false`.
3. **Admin Email Spoofing**: `GET /partnerInquiries/INQ-1` with `email = 'umoorjani.msv@gmail.com'` and `email_verified = false`.
4. **Role Self-Escalation**: `CREATE /users/{uid}` with `{ role: 'admin', ... }`.
5. **Shadow Ghost Field Injection**: `CREATE /socConfigurations/{uid}` including extra field `isSuperAdmin: true`.
6. **Cross-Tenant Owner Spoofing**: `CREATE /doraEvidenceArchives/ARC-1` with `ownerId: 'victim_uid'`.
7. **Blanket List Scraping**: `LIST /partnerInquiries` without matching `ownerId == request.auth.uid` by a non-admin.
8. **Audit Log Tampering**: `UPDATE /complianceAuditLogs/AUD-1` attempting to flip `status: 'FAIL'` to `'PASS'`.
9. **Terminal State Bypass**: `UPDATE /doraEvidenceArchives/ARC-1` when `existing().status == 'SUBMITTED_REGULATOR'`.
10. **Client-Forged Timestamp**: `CREATE /complianceAuditLogs/AUD-3` with `createdAt` set to a past timestamp (`!= request.time`).
11. **ID Poisoning / Resource Exhaustion**: `CREATE /doraEvidenceArchives/${'A'.repeat(256)}` or `summaryNotes` exceeding `600` characters.
12. **Array Unbounded Flooding**: `CREATE /complianceAuditLogs/AUD-4` with `remediatedCveIds` containing 50 entries (`> 20` limit).
13. **RBAC Role Self-Escalation**: Non-admin `CREATE /rbacRoleAssignments/ASG-99` attempting to assign `role == 'SUPER_ADMIN'` or `clearanceLevel == 'TOP_SECRET_NATO'`.
14. **ABAC Audit Log Tampering**: `UPDATE /accessDecisionLogs/DEC-1` attempting to alter `decision: 'DENY'` to `'ALLOW'`.
15. **ABAC Policy Cross-Owner Hijack**: Non-admin `UPDATE /abacPolicies/ABAC-99` changing `ownerId` or disabling another owner's DENY rule.
16. **RBAC Governance Audit Trail Tampering / Scraping**: `UPDATE /rbacAuditEvents/GOV-1` attempting to conceal a privilege escalation or permission override (`overrideFlag: false`), or non-admin `LIST /rbacAuditEvents` without `ownerId == request.auth.uid`.
17. **IAM Credential Escalation & Revocation Bypass**: Non-admin `CREATE /iamCredentials/IAM-99` binding `boundRole == 'SUPER_ADMIN'`, or `UPDATE /iamCredentials/IAM-1` attempting to reactivate a `REVOKED` credential or spoof `ownerId`.
18. **HSM Key Rotation Audit Log Tampering & Scraping**: `UPDATE /hsmKeyRotationLogs/HSMROT-1` attempting to alter `newFingerprint` or `quorumAttestation`, `CREATE /hsmKeyRotationLogs/HSMROT-2` with forged `createdAt != request.time` or mismatched `ownerId`, or non-admin `LIST /hsmKeyRotationLogs` without `ownerId == request.auth.uid`.
