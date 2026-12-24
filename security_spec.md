# Security Specification — Khidmat Community Welfare

## 1. Data Invariants
1. **Identity Integrity**: Every document created by a user must bind its owner UID (`uid`, `creatorId`, `volunteerUid`, or `contributorUid`) to `request.auth.uid`. Verified email (`request.auth.token.email_verified == true`) is required for all writes.
2. **PII Isolation (Split Collection)**: Public `helpRequests/{requestId}` documents never contain phone numbers, street addresses, or emails. Sensitive contact details live strictly inside `helpRequests/{requestId}/private/contact` and are readable only by the request creator, a volunteer with an existing pledge document at `helpRequests/{requestId}/pledges/{uid}`, or an admin.
3. **Immutable Ownership & Temporal Integrity**: `creatorId`, `uid`, `volunteerUid`, `contributorUid`, and `createdAt` cannot be modified after creation. `createdAt` and `updatedAt` must equal `request.time`.
4. **Role Hardening**: Users cannot self-assign `coordinator` or admin privileges. `users/{userId}` creates must set `role == 'member'` and `pledgesCount == 0`.
5. **Atomicity Guarantee (`getAfter`)**: Creating a `VolunteerPledge` must atomically update the parent `HelpRequest` `pledgeCount` by `+1`. Creating a `DriveContribution` must atomically update the parent `ReliefDrive` `collectedCount` by `+quantity`.
6. **Terminal State Locking**: Once a `HelpRequest` reaches `status == 'fulfilled'` or `status == 'closed'`, or a `ReliefDrive` reaches `status == 'completed'`, non-admin users cannot update it.
7. **Strict Key & Size Enforcement**: Every create uses `hasAll` + `hasOnly` and every string has explicit `.size()` bounds. Document IDs are hardened via `isValidId()`.
8. **Secure List Queries**: Public collections explicitly evaluate `resource.data.isPublic == true`. Private collections restrict reads to the owner/creator/admin.

## 2. Dirty Dozen Attack Payloads (Expected: PERMISSION_DENIED)
1. **Shadow Field Injection on HelpRequest create**: `{ ..., isVerified: true }` -> Rejected by `hasOnly`.
2. **Identity Spoofing on HelpRequest create**: `{ creatorId: "other-user-id", ... }` -> Rejected by `creatorId == request.auth.uid`.
3. **Self-Assigned Role Escalation on UserProfile create**: `{ role: "coordinator", ... }` -> Rejected by `role == 'member'`.
4. **Unverified Admin Email Spoof**: Token `{ email: "masgharali276@gmail.com", email_verified: false }` creating a `WelfareService` -> Rejected by `email_verified == true`.
5. **Client Timestamp Forgery**: `{ createdAt: "2020-01-01T00:00:00Z", ... }` -> Rejected by `createdAt == request.time`.
6. **ID Poisoning Attack**: Writing to `/helpRequests/invalid$id!with*symbols` or >128 chars -> Rejected by `isValidId(requestId)`.
7. **PII Leak Read**: Non-owner, non-pledged authenticated user reading `/helpRequests/{id}/private/contact` -> Rejected by split-collection Master Gate.
8. **Orphaned VolunteerPledge Without Counter Sync**: Creating `/helpRequests/{id}/pledges/{uid}` without incrementing parent `pledgeCount` in the same batch -> Rejected by `getAfter`.
9. **Terminal State Re-open**: Non-admin changing `HelpRequest` from `status: "fulfilled"` back to `status: "open"` -> Rejected by terminal state guard.
10. **Value Poisoning on Update**: Updating `title` to a 5,000-character string or non-string -> Rejected by `isValidHelpRequest(incoming())`.
11. **Negative Drive Contribution**: Creating `DriveContribution` with `quantity: -10` -> Rejected by `quantity >= 1 && quantity <= 500`.
12. **Blanket User List Scraping**: Listing `/users` as a regular member -> Rejected because `/users` has no blanket `allow list`.
