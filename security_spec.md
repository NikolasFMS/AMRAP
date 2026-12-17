# AMRAP Timer Firestore Security Specification

## 1. Data Invariants
1. **Strict Ownership & Verified Identity**: Every document under `/users/{userId}`, `/users/{userId}/workouts/{workoutId}`, and `/users/{userId}/presets/{presetId}` is strictly private to the authenticated, email-verified user whose `request.auth.uid == userId`.
2. **Master Gate Parent Integrity**: No workout record or preset can be read, created, updated, or deleted unless the parent profile `/users/{userId}` exists and has `ownerId == request.auth.uid`.
3. **Immutable Ownership & Timestamps**: `ownerId`, `id`, and `createdAt` can never be mutated after creation; `createdAt` (on create) and `updatedAt` (on create and update) MUST strictly equal `request.time`.
4. **Strict Keys & Volumetric Boundaries**: Every create validates exact required and allowed keys (`hasAll` + `hasOnly`), every update uses named Action-Based `affectedKeys().hasOnly(...)` combined with the full `isValid[Entity]` validator, every string enforces `.size()` bounds, every ID matches `^[a-zA-Z0-9_\-]+$` (`<= 128`), and every array enforces `.size() <= MAX` plus element type validation.
5. **Default Deny**: Any unmatched path (including `/test/connection` and unknown collections) is denied by default.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Read (`GET /users/alice`)**: No auth token attempting to read a profile.
2. **Unverified Email Write (`CREATE /users/alice`)**: Auth token with `email_verified: false` attempting to create a profile.
3. **Cross-User Profile Read (`GET /users/bob` as `alice`)**: Authenticated user reading another user's settings/profile.
4. **Identity Spoofing on Create (`CREATE /users/alice` with `ownerId: "bob"`)**: Attempting to store another UID in `ownerId`.
5. **Shadow Field Injection (`CREATE /users/alice` with `isAdmin: true`)**: Extra undocumented field bypassing schema.
6. **Client Timestamp Forgery (`CREATE /users/alice/workouts/w1` with backdated `createdAt`)**: Client-supplied timestamp instead of `request.time`.
7. **Orphaned Subcollection Write (`CREATE /users/alice/workouts/w1` when `/users/alice` does not exist)**: Violating Master Gate parent requirement.
8. **ID Poisoning (`CREATE /users/alice/workouts/bad..id$%` or >128 chars)**: Invalid characters or oversized document ID.
9. **Oversized String / Value Poisoning (`UPDATE /users/alice` with 500-char `workoutName` or invalid `theme: "hacked"`)**: Exceeding string maxLength or enum allowlist on an allowed update key.
10. **Unbounded Array Exhaustion (`CREATE /users/alice/workouts/w1` with 20 exercises > max 15)**: Exceeding array size ceiling.
11. **Immutable Field Tampering (`UPDATE /users/alice/workouts/w1` modifying `ownerId` or `createdAt`)**: Mutating immortal fields during an update.
12. **Unscoped / Cross-User List Scraping (`LIST /users/bob/workouts` as `alice`)**: Querying another user's workouts collection.
