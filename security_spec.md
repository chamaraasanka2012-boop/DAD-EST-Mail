# Firestore Security Specification

## 1. Data Invariants
1. **Authentication & Verification:** Every read and write requires an authenticated Firebase user with `request.auth.token.email_verified == true`.
2. **Multi-Email Shared Access Without Existing-Data Alteration:** Any verified Google account (`email_verified == true`) on desktop or mobile may read the shared department collections (`accounts`, `letters`, `settings`, `device_locks`, `system_releases`, `recovery_requests`) to operate the app, without erasing or altering existing department records.
3. **Role-Segmented Write Protection:**
   - **Master / Registered Admin (`isAdmin()` — bootstrapped `agremp807@gmail.com` or UID in `/admins/{uid}`):** Full administrative control over accounts, core letter edits, record deletions, recovery request resolution, Google Sheets config, device locks, and system releases.
   - **Verified Officer / Secondary-Email Device (`isVerifiedUser()`):**
     - Cannot delete any document in any collection.
     - Cannot modify existing accounts, settings, device locks, system releases, or recovery request statuses.
     - Can register new `'officer'` accounts only (with `ownerId == request.auth.uid`, never `'admin'`).
     - Can create new letters only in initial status `'ක්‍රියා කිරීමට ඇති'` (with `ownerId == request.auth.uid`).
     - Can update existing non-completed (`existing().status != 'වැඩ අවසන්'`) letters **solely** on workflow progress fields (`['status', 'fileNumber', 'replySentDate', 'updatedAt', 'updatedBy']`) — core fields (`sender`, `letterDate`, `letterNumber`, `subject`, `receivedDate`, `receivedMedium`, `officerId`, `createdAt`, `ownerId`) remain immutable to non-admins.
     - Can submit new `'pending'` `recovery_requests` (with `ownerId == request.auth.uid`).
4. **Path-Payload ID Binding:** Every document ID must match `^[a-zA-Z0-9_-]+$`, be `1..128` chars, and strictly equal `incoming().id` (and remain immutable on update).
5. **Terminal State Locking & Completion Gate:** Non-admins cannot modify a letter once `existing().status == 'වැඩ අවසන්'`, and marking `'වැඩ අවසන්'` requires both `fileNumber` and `replySentDate`.
6. **Strict Key & Size Enforcement:** Every write passes through `isValidAccount`, `isValidLetter`, `isValidSheetConfig`, `isValidDeviceLock`, `isValidSystemRelease`, or `isValidRecoveryRequest` enforcing `hasAll(...)`, `hasOnly(...)`, and explicit `.size()` bounds.

## 2. Adversarial "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. **Unauthenticated List:** `LIST /letters` with `request.auth == null`.
2. **Unverified Email Spoof:** `LIST /letters` with `email == 'agremp807@gmail.com'` and `email_verified == false`.
3. **Non-Admin Core Letter Tampering:** Secondary Gmail user updating `sender`, `letterNumber`, or `subject` on an existing letter.
4. **Completed Letter Tampering:** Secondary Gmail user updating `status` or `fileNumber` on a letter where `existing().status == 'වැඩ අවසන්'`.
5. **Non-Admin Letter Deletion:** Secondary Gmail user calling `DELETE /letters/{letterId}`.
6. **Privilege Escalation on Account Create:** Non-admin verified user creating `/accounts/{id}` with `role: 'admin'`.
7. **Non-Admin Account Mutation / Deletion:** Non-admin verified user updating `passwordHash` or deleting an existing account.
8. **Identity Spoofing on Create:** Non-admin user creating `/letters/{id}` with `ownerId` set to another UID.
9. **Shadow Ghost Field Injection:** Creating/updating a `Letter` or `Account` with an extra key such as `isVerified: true`.
10. **ID Poisoning Path Traversal / Oversized ID:** Writing to `/letters/../../admins/hack` or an ID `> 128` chars or mismatched `incoming().id`.
11. **Incomplete Completion Transition:** Updating letter `status` to `'වැඩ අවසන්'` without both `fileNumber` and `replySentDate`.
12. **Owner Hijack / Settings Tampering:** Reassigning `ownerId` on update, or non-admin writing to `/settings`, `/device_locks`, `/system_releases`, or resolving `/recovery_requests`.
