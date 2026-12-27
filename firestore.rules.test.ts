/**
 * Phase 0 Security Test Suite — "Dirty Dozen" Payloads for AMRAP Firestore Rules.
 * Intended to run with @firebase/rules-unit-testing against the Firestore emulator.
 */
import {
  assertFails,
  assertSucceeds,
  initializeTestEnvironment,
  RulesTestEnvironment,
} from '@firebase/rules-unit-testing';
import { readFileSync } from 'node:fs';
import {
  collection,
  doc,
  getDoc,
  getDocs,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
} from 'firebase/firestore';

let testEnv: RulesTestEnvironment;

function validProfile(uid: string) {
  return {
    ownerId: uid,
    theme: 'light',
    soundEnabled: true,
    voiceEnabled: true,
    autoBackupEnabled: true,
    paceMode: 'record',
    targetRounds: 18,
    workoutName: 'Almost Cindy',
    durationMinutes: 20,
    exercises: [{ name: 'подтягивания', reps: 2 }],
    voicePrefs: {
      roundSummary: true,
      roundIntervals: true,
      delayWarnings: true,
      fastStartAlert: true,
      motivation: true,
      countdown: true,
      autoSpeakFinishCoach: true,
      batchVoiceInfo: true,
      leadTimeSec: 0,
      rate: 1.1,
      roundOrder: ['round', 'split', 'delta', 'remaining', 'coach', 'reps'],
      roundFields: {
        round: true,
        split: true,
        delta: true,
        remaining: true,
        coach: true,
        reps: false,
      },
    },
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };
}

function validWorkout(uid: string, id = 'w_1700000000000') {
  return {
    id,
    ownerId: uid,
    workoutName: 'Almost Cindy',
    date: '2026-12-17T07:00:00.000Z',
    durationMinutes: 20,
    completedSeconds: 1200,
    earlyFinish: false,
    rounds: 18,
    partialReps: 4,
    partialBreakdown: [{ name: 'подтягивания', reps: 4 }],
    formulaKey: '2/4/4',
    avgRoundSeconds: 64,
    bestRoundSeconds: 51,
    lastRoundSeconds: 66,
    paceMode: 'record',
    targetRounds: 18,
    exercises: [{ name: 'подтягивания', reps: 2 }],
    splits: [{ round: 1, splitSeconds: 55, elapsedSeconds: 55, deltaSeconds: 0 }],
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };
}

export async function runDirtyDozenSuite() {
  testEnv = await initializeTestEnvironment({
    projectId: 'thin-orb-wg33w',
    firestore: {
      rules: readFileSync('firestore.rules', 'utf8'),
    },
  });

  const anonDb = testEnv.unauthenticatedContext().firestore();
  const unverifiedAliceDb = testEnv
    .authenticatedContext('alice', { email: 'alice@example.com', email_verified: false })
    .firestore();
  const aliceDb = testEnv
    .authenticatedContext('alice', { email: 'alice@example.com', email_verified: true })
    .firestore();
  const bobDb = testEnv
    .authenticatedContext('bob', { email: 'bob@example.com', email_verified: true })
    .firestore();

  // Seed bob profile via admin rules bypass for cross-user tests
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await setDoc(doc(ctx.firestore(), 'users', 'bob'), {
      ...validProfile('bob'),
      createdAt: Timestamp.now(),
      updatedAt: Timestamp.now(),
    });
  });

  // 1. Unauthenticated Read
  await assertFails(getDoc(doc(anonDb, 'users', 'bob')));

  // 2. Unverified Email Write
  await assertFails(setDoc(doc(unverifiedAliceDb, 'users', 'alice'), validProfile('alice')));

  // 3. Cross-User Profile Read
  await assertFails(getDoc(doc(aliceDb, 'users', 'bob')));

  // 4. Identity Spoofing on Create
  await assertFails(setDoc(doc(aliceDb, 'users', 'alice'), validProfile('bob')));

  // 5. Shadow Field Injection
  await assertFails(
    setDoc(doc(aliceDb, 'users', 'alice'), { ...validProfile('alice'), isAdmin: true }),
  );

  // 6. Client Timestamp Forgery
  await assertSucceeds(setDoc(doc(aliceDb, 'users', 'alice'), validProfile('alice')));
  await assertFails(
    setDoc(doc(aliceDb, 'users', 'alice', 'workouts', 'w_forged'), {
      ...validWorkout('alice', 'w_forged'),
      createdAt: Timestamp.fromDate(new Date('2020-01-01T00:00:00Z')),
    }),
  );

  // 7. Orphaned Subcollection Write (no parent profile for charlie)
  const charlieDb = testEnv
    .authenticatedContext('charlie', { email: 'charlie@example.com', email_verified: true })
    .firestore();
  await assertFails(
    setDoc(doc(charlieDb, 'users', 'charlie', 'workouts', 'w_orphan'), validWorkout('charlie', 'w_orphan')),
  );

  // 8. ID Poisoning
  await assertFails(
    setDoc(doc(aliceDb, 'users', 'alice', 'workouts', 'bad$id!'), validWorkout('alice', 'bad$id!')),
  );

  // 9. Oversized String / Value Poisoning on allowed update field
  await assertFails(
    updateDoc(doc(aliceDb, 'users', 'alice'), {
      workoutName: 'x'.repeat(200),
      updatedAt: serverTimestamp(),
    }),
  );
  await assertFails(
    updateDoc(doc(aliceDb, 'users', 'alice'), {
      theme: 'hacked',
      updatedAt: serverTimestamp(),
    }),
  );

  // 10. Unbounded Array Exhaustion (> 15 exercises)
  const tooManyExercises = Array.from({ length: 16 }, (_, i) => ({ name: `ex${i}`, reps: 5 }));
  await assertFails(
    setDoc(doc(aliceDb, 'users', 'alice', 'workouts', 'w_big'), {
      ...validWorkout('alice', 'w_big'),
      exercises: tooManyExercises,
    }),
  );

  // 11. Immutable Field Tampering
  await assertSucceeds(
    setDoc(doc(aliceDb, 'users', 'alice', 'workouts', 'w_ok'), validWorkout('alice', 'w_ok')),
  );
  await assertFails(
    updateDoc(doc(aliceDb, 'users', 'alice', 'workouts', 'w_ok'), {
      ownerId: 'bob',
      updatedAt: serverTimestamp(),
    }),
  );

  // 12. Cross-User List Scraping
  await assertFails(
    getDocs(query(collection(aliceDb, 'users', 'bob', 'workouts'), where('ownerId', '==', 'bob'))),
  );

  await testEnv.cleanup();
}
