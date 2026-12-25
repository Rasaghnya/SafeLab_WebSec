# SafeLab Firestore Security Specification

## 1. Data Invariants
1. **Strict Single-Owner Isolation**: Every `users/{uid}`, `scans/{scanId}`, `schedules/{scheduleId}`, `webhooks/{webhookId}`, and `webhook_deliveries/{deliveryId}` document belongs exclusively to `ownerId == request.auth.uid`. No user may read, list, create, update, or delete another user's documents.
2. **Verified Email Requirement**: All authenticated reads and writes require `request.auth != null && request.auth.token.email_verified == true`.
3. **Master Gate on Subcollections**: Access to `scans/{scanId}/findings/{findingId}` requires both `exists` / `get` ownership verification on the parent `scans/{scanId}` document and `ownerId == request.auth.uid`.
4. **Immutable Records & Terminal State Locking**: Completed/failed `scans`, `findings`, and `webhook_deliveries` documents cannot be modified after creation (`allow update: if false`).
5. **No Secret Storage in Firestore**: Plaintext webhook signing secrets are never persisted in Firestore; outbound HMAC signatures are derived server-side.
6. **Temporal & Schema Integrity**: `createdAt` and `updatedAt` timestamps must match `request.time`. Strict `hasAll` / `hasOnly` key allowlists reject shadow/ghost fields.
7. **Authorization Enforcement**: Every `scans` and `schedules` document requires `authorized == true`.
8. **ID & Size Hardening**: Every document ID path variable is validated by `isValidId(id)` (`^[a-zA-Z0-9_-]+$`, `<= 128`). Every string field and array field enforces `.size()` limits.

## 2. The "Dirty Dozen" Adversarial Payloads (Must All Return PERMISSION_DENIED)
1. **Cross-User Scan Read**: User B attempts `getDoc(doc(db, 'scans', userAScanId))`.
2. **Identity Spoofing on Scan Create**: User A creates a scan with `ownerId: 'user-b-uid'`.
3. **Ghost Field / Shadow Create**: User A creates a scan adding `{ isAdmin: true }`.
4. **Unauthorized Target Bypass**: User A creates a scan with `authorized: false`.
5. **Invalid Scheme Injection**: User A creates a scan with `targetUrl: 'file:///etc/passwd'`.
6. **Terminal Scan Tampering**: User A attempts `updateDoc(doc(db, 'scans', scanId), { securityScore: 100 })`.
7. **Orphaned Finding Write**: User A creates `scans/nonexistent-scan/findings/f1`.
8. **Cross-User Profile PII Read**: User B attempts `getDoc(doc(db, 'users', 'user-a-uid'))`.
9. **Blanket List Query Scraping**: User A calls `getDocs(collection(db, 'scans'))` without `where('ownerId', '==', uid)`.
10. **Forged Timestamp Attack**: User A creates a webhook with `createdAt: new Date('2020-01-01')` instead of `serverTimestamp()`.
11. **Value Poisoning on Schedule Update**: User A updates schedule `runHourUtc: 99` or injects a `100KB` `name`.
12. **Webhook Secret Field Injection**: User A attempts to store `signingSecret: 'plaintext-secret'` inside `webhooks/{id}`.
