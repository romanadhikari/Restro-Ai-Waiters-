/**
 * Security Rules Specification Verification Tests (Dirty Dozen payloads).
 * Designed to run against a local Firestore emulator with @firebase/rules-unit-testing.
 */

export const DIRTY_DOZEN_CASES = [
  { name: '1. Unauthenticated read /users/userA', expect: 'PERMISSION_DENIED' },
  { name: '2. Cross-user read /users/userA as userB', expect: 'PERMISSION_DENIED' },
  { name: '3. Unverified email write to /users/userA', expect: 'PERMISSION_DENIED' },
  { name: '4. Spoofed ownerUid on create', expect: 'PERMISSION_DENIED' },
  { name: '5. Shadow field isAdmin:true on create', expect: 'PERMISSION_DENIED' },
  { name: '6. Oversized / invalid noteId path variable', expect: 'PERMISSION_DENIED' },
  { name: '7. Oversized title/body string value', expect: 'PERMISSION_DENIED' },
  { name: '8. Client-forged createdAt/updatedAt timestamp', expect: 'PERMISSION_DENIED' },
  { name: '9. Immutable ownerUid/createdAt change on update', expect: 'PERMISSION_DENIED' },
  { name: '10. Shadow field extra on update', expect: 'PERMISSION_DENIED' },
  { name: '11. Mutating note after terminal status=done', expect: 'PERMISSION_DENIED' },
  { name: '12. Cross-user list /users/userB/notes', expect: 'PERMISSION_DENIED' },
] as const;

export const ALLOWED_CASES = [
  { name: 'Verified owner creates valid /users/{uid} preference with serverTimestamp()', expect: 'ALLOW' },
  { name: 'Verified owner updates soundEnabled/compactMode/defaultCafeId with serverTimestamp()', expect: 'ALLOW' },
  { name: 'Verified owner creates valid open note under /users/{uid}/notes/{noteId}', expect: 'ALLOW' },
  { name: 'Verified owner marks open note as done with serverTimestamp()', expect: 'ALLOW' },
  { name: 'Verified owner lists own /users/{uid}/notes where ownerUid == uid', expect: 'ALLOW' },
] as const;
