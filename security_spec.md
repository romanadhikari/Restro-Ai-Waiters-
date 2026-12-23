# Security Specification — Firestore Rules

Database: `ai-studio-1f0552c6-3ff4-4c81-959c-ce541f810c35` (Project `strange-xanthometer-f6t0w`).
Primary restaurant/QR/billing/image data stays in Cloud SQL PostgreSQL; Firestore holds private per-user preferences (`/users/{userId}`) and operational notes (`/users/{userId}/notes/{noteId}`).

## 1. Data Invariants
1. Every document under `/users/{userId}` and `/users/{userId}/notes/{noteId}` belongs strictly to the authenticated, email-verified user matching `userId` and `data.ownerUid == request.auth.uid`.
2. No PII (`email`, `phone`, `address`) is stored in Firestore user preference or note docs.
3. All document IDs match `^[a-zA-Z0-9_\-]+$` with length `1..128`.
4. All strings have explicit `.size()` bounds (`title <= 120`, `body <= 1000`, `ownerUid <= 128`).
5. `createdAt` and `updatedAt` are strictly validated against `request.time`; `createdAt` and `ownerUid` are immutable after create.
6. Notes reaching terminal status `'done'` cannot be modified via normal update actions.
7. Default-deny catch-all blocks all unmatched collections/operations.

## 2. The "Dirty Dozen" Attack Payloads
1. **Unauthenticated read** of `/users/userA`.
2. **Cross-user read** of `/users/userA` by `userB`.
3. **Unverified email write** (`email_verified: false`) to `/users/userA`.
4. **Identity spoofing create** where `ownerUid: "victim"` while authenticated as `userA`.
5. **Shadow field injection** on create (`isAdmin: true` or `role: "super_admin"`).
6. **Oversized ID poisoning** (`noteId` of 200 chars or containing invalid characters).
7. **Oversized string poisoning** (`title` of 500 chars or `body` of 5,000 chars).
8. **Client-forged timestamp** (`createdAt` or `updatedAt` != `request.time`).
9. **Immutable field tampering** on update (`ownerUid` or `createdAt` changed).
10. **Shadow field injection** on update (adding `extra: 1`).
11. **Terminal state mutation** (updating a note whose existing `status` is `'done'`).
12. **Blanket list query** attempting to list `/users/userB/notes` as `userA` or list `/users` directly.
