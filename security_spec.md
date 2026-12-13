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
