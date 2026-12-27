import { initializeApp } from 'https://www.gstatic.com/firebasejs/11.4.0/firebase-app.js';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
} from 'https://www.gstatic.com/firebasejs/11.4.0/firebase-auth.js';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocFromServer,
  getDocs,
  getFirestore,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'https://www.gstatic.com/firebasejs/11.4.0/firebase-firestore.js';

const OperationType = Object.freeze({
  CREATE: 'create',
  UPDATE: 'update',
  DELETE: 'delete',
  LIST: 'list',
  GET: 'get',
  WRITE: 'write',
});

let app = null;
let auth = null;
let db = null;
let googleProvider = null;
let currentUser = null;
let authReady = false;
let initialized = false;
let initError = null;
let lastError = null; // { code: string, message: string } | null
let projectId = '';
let syncStatus = 'idle'; // 'idle' | 'syncing' | 'synced' | 'error' | 'offline'
let lastSyncedAt = null;
let lastSettingsHash = '';
let settingsDebounceTimer = null;
let profileEnsuredUid = null;

const knownCloudWorkoutIds = new Set();
const knownCloudPresetIds = new Set();
const listeners = new Set();

function notifyListeners() {
  const snapshot = getCloudState();
  listeners.forEach((cb) => {
    try { cb(snapshot); } catch (e) {}
  });
}

function getCloudState() {
  return {
    initialized,
    authReady,
    initError,
    lastError,
    projectId,
    syncStatus,
    lastSyncedAt,
    user: currentUser
      ? {
          uid: currentUser.uid,
          email: currentUser.email || '',
          displayName: currentUser.displayName || '',
          photoURL: currentUser.photoURL || '',
          emailVerified: !!currentUser.emailVerified,
        }
      : null,
  };
}

function handleFirestoreError(error, operationType, path) {
  const errInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth && auth.currentUser ? auth.currentUser.uid : null,
      email: auth && auth.currentUser ? auth.currentUser.email : null,
      emailVerified: auth && auth.currentUser ? auth.currentUser.emailVerified : null,
      isAnonymous: auth && auth.currentUser ? auth.currentUser.isAnonymous : null,
      tenantId: auth && auth.currentUser ? auth.currentUser.tenantId : null,
      providerInfo:
        auth && auth.currentUser && Array.isArray(auth.currentUser.providerData)
          ? auth.currentUser.providerData.map((p) => ({
              providerId: p.providerId,
              email: p.email,
            }))
          : [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function testConnection() {
  if (!db) return;
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
      syncStatus = 'offline';
      notifyListeners();
    }
  }
}

// ==================== PAYLOAD SANITIZERS (SYNCHRONIZED WITH firebase-blueprint.json) ====================
function sanitizeId(raw, fallbackPrefix = 'item') {
  const cleaned = String(raw || '')
    .trim()
    .replace(/[^a-zA-Z0-9_\-]/g, '_')
    .slice(0, 128);
  return cleaned.length > 0 ? cleaned : `${fallbackPrefix}_${Date.now()}`;
}

function clampNum(val, min, max, fallback = 0) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

function sanitizeTheme(val) {
  if (['light', 'medium', 'dark'].includes(val)) return val;
  if (val === 'oled' || val === 'cyber') return 'dark';
  return 'light';
}

function sanitizePaceMode(val) {
  return ['session', 'record', 'target'].includes(val) ? val : 'record';
}

const VOICE_ROUND_KEYS = ['round', 'split', 'delta', 'remaining', 'coach', 'reps'];

function sanitizeVoiceRoundOrder(order) {
  const result = [];
  if (Array.isArray(order)) {
    for (const raw of order) {
      const key = String(raw || '').trim();
      if (VOICE_ROUND_KEYS.includes(key) && !result.includes(key)) {
        result.push(key);
      }
    }
  }
  for (const key of VOICE_ROUND_KEYS) {
    if (!result.includes(key)) result.push(key);
  }
  return result;
}

function sanitizeVoiceRoundFields(fields) {
  const src = fields && typeof fields === 'object' ? fields : {};
  return {
    round: src.round !== false,
    split: src.split !== false,
    delta: src.delta !== false,
    remaining: src.remaining !== false,
    coach: src.coach !== false,
    reps: src.reps === true,
  };
}

function sanitizeVoicePrefs(vp) {
  const src = vp && typeof vp === 'object' ? vp : {};
  return {
    roundSummary: src.roundSummary !== false,
    roundIntervals: src.roundIntervals !== false,
    delayWarnings: src.delayWarnings !== false,
    fastStartAlert: src.fastStartAlert !== false,
    motivation: src.motivation !== false,
    countdown: src.countdown !== false,
    autoSpeakFinishCoach: src.autoSpeakFinishCoach !== false,
    batchVoiceInfo: src.batchVoiceInfo !== false,
    leadTimeSec: Math.round(clampNum(src.leadTimeSec, 0, 3, 0)),
    rate: clampNum(src.rate, 0.5, 2.0, 1.1),
    roundOrder: sanitizeVoiceRoundOrder(src.roundOrder),
    roundFields: sanitizeVoiceRoundFields(src.roundFields),
  };
}

function sanitizeSetupExercises(list) {
  if (!Array.isArray(list)) return [];
  return list.slice(0, 15).map((ex) => ({
    name: String((ex && ex.name) || 'упражнение').trim().slice(0, 60) || 'упражнение',
    reps: Math.round(clampNum(ex && (ex.reps ?? ex.repsPerRound), 1, 999, 10)),
  }));
}

function sanitizeRecordExercises(list) {
  if (!Array.isArray(list)) return [];
  return list.slice(0, 15).map((ex) => ({
    name: String((ex && ex.name) || 'упражнение').trim().slice(0, 60) || 'упражнение',
    repsPerRound: Math.round(clampNum(ex && (ex.repsPerRound ?? ex.reps), 1, 999, 1)),
    totalReps: Math.round(clampNum(ex && ex.totalReps, 0, 100000, 0)),
  }));
}

function sanitizePartialBreakdown(list) {
  if (!Array.isArray(list)) return [];
  return list
    .slice(0, 15)
    .map((ex) => ({
      name: String((ex && ex.name) || 'упражнение').trim().slice(0, 60) || 'упражнение',
      reps: Math.round(clampNum(ex && ex.reps, 0, 999, 0)),
    }))
    .filter((ex) => ex.reps > 0);
}

function sanitizeSplits(list) {
  if (!Array.isArray(list)) return [];
  return list.slice(0, 500).map((s, idx) => ({
    round: Math.round(clampNum(s && s.round, 1, 500, idx + 1)),
    durationMs: Math.round(clampNum(s && s.durationMs, 0, 21600000, 0)),
    timestamp: Math.round(clampNum(s && s.timestamp, 0, 9999999999999, 0)),
    deltaSecs: s && Number.isFinite(Number(s.deltaSecs)) ? Math.round(Number(s.deltaSecs)) : null,
  }));
}

function computeFormulaKey(exercises) {
  if (!Array.isArray(exercises) || exercises.length === 0) return '';
  return exercises
    .slice(0, 15)
    .map((e) => Math.round(clampNum(e && (e.repsPerRound ?? e.reps), 0, 999, 0)))
    .join('/')
    .slice(0, 64);
}

function buildUserSettingsFields(settings) {
  const s = settings && typeof settings === 'object' ? settings : {};
  return {
    theme: sanitizeTheme(s.theme),
    soundEnabled: s.soundEnabled !== false,
    voiceEnabled: s.voiceEnabled !== false,
    autoBackupEnabled: s.autoBackupEnabled !== false,
    paceMode: sanitizePaceMode(s.paceMode),
    targetRounds: Math.round(clampNum(s.targetRounds, 0, 300, 0)),
    workoutName: String(s.workoutName || '20 MIN AMRAP').trim().slice(0, 80) || '20 MIN AMRAP',
    durationMinutes: Math.round(clampNum(s.durationMinutes, 1, 180, 20)),
    exercises: sanitizeSetupExercises(s.exercises),
    voicePrefs: sanitizeVoicePrefs(s.voicePrefs),
  };
}

function toCloudWorkoutFields(uid, localRec) {
  const workoutId = sanitizeId(localRec && localRec.id, 'wod');
  const durationMinutes = Math.round(clampNum(localRec && localRec.presetMinutes, 1, 180, 20));
  const completedSeconds = Math.round(clampNum((localRec && localRec.totalDurationMs) / 1000, 0, 21600, 0));
  const plannedSeconds = durationMinutes * 60;
  const earlyFinish =
    typeof localRec.earlyFinish === 'boolean'
      ? localRec.earlyFinish
      : completedSeconds > 0 && completedSeconds < plannedSeconds - 30;
  const exercises = sanitizeRecordExercises(localRec && localRec.exercises);
  const partialBreakdown = sanitizePartialBreakdown(localRec && localRec.partialBreakdown);
  const formulaKey =
    (localRec && typeof localRec.formulaKey === 'string' && localRec.formulaKey.trim())
      ? localRec.formulaKey.trim().slice(0, 64)
      : computeFormulaKey(exercises);

  return {
    id: workoutId,
    ownerId: uid,
    workoutName: String((localRec && localRec.workoutName) || 'AMRAP').trim().slice(0, 80) || 'AMRAP',
    date: String((localRec && localRec.date) || new Date().toISOString()).slice(0, 40),
    durationMinutes,
    completedSeconds,
    earlyFinish,
    rounds: Math.round(clampNum(localRec && localRec.completedRounds, 0, 500, 0)),
    partialReps: Math.round(clampNum(localRec && localRec.partialRepsTotal, 0, 5000, 0)),
    partialBreakdown,
    formulaKey,
    avgRoundSeconds: Math.round(clampNum((localRec && localRec.avgSplitMs) / 1000, 0, 21600, 0)),
    bestRoundSeconds: Math.round(clampNum((localRec && localRec.bestSplitMs) / 1000, 0, 21600, 0)),
    lastRoundSeconds: Math.round(clampNum((localRec && localRec.lastSplitMs) / 1000, 0, 21600, 0)),
    paceMode: sanitizePaceMode(localRec && localRec.paceMode),
    targetRounds: Math.round(clampNum(localRec && localRec.targetRounds, 0, 300, 0)),
    exercises,
    splits: sanitizeSplits(localRec && localRec.splits),
  };
}

function fromCloudWorkout(docData) {
  const rawExercises = Array.isArray(docData.exercises) ? docData.exercises : [];
  const partialBreakdown = Array.isArray(docData.partialBreakdown) ? docData.partialBreakdown : [];
  const partialRepsTotal = Number(docData.partialReps) || 0;
  const rounds = Number(docData.rounds) || 0;

  let exercises = rawExercises.map((e) => ({ ...e }));
  const rawTotal = exercises.reduce((acc, e) => acc + (Number(e.totalReps) || 0), 0);
  const baseRoundsTotal = exercises.reduce((acc, e) => acc + (Number(e.repsPerRound) || 0) * rounds, 0);

  // Self-heal legacy cloud docs where partialReps was saved without adding to exercises[].totalReps
  if (partialRepsTotal > 0 && exercises.length > 0 && rawTotal === baseRoundsTotal && partialBreakdown.length > 0) {
    const partialByName = new Map(
      partialBreakdown.map((p) => [String(p.name || '').trim().toLowerCase(), Number(p.reps) || 0])
    );
    exercises = exercises.map((e) => {
      const add = partialByName.get(String(e.name || '').trim().toLowerCase()) || 0;
      return { ...e, totalReps: (Number(e.totalReps) || 0) + add };
    });
  }

  const exercisesSum = exercises.reduce((acc, e) => acc + (Number(e.totalReps) || 0), 0);
  const totalRepsSum =
    partialRepsTotal > 0 && exercisesSum === baseRoundsTotal
      ? exercisesSum + partialRepsTotal
      : exercisesSum;

  return {
    id: docData.id,
    date: docData.date,
    workoutName: docData.workoutName,
    presetMinutes: docData.durationMinutes,
    totalDurationMs: (Number(docData.completedSeconds) || 0) * 1000,
    earlyFinish: !!docData.earlyFinish,
    completedRounds: rounds,
    partialRepsTotal,
    partialBreakdown,
    formulaKey: docData.formulaKey || computeFormulaKey(exercises),
    totalRepsSum,
    avgSplitMs: (Number(docData.avgRoundSeconds) || 0) * 1000,
    bestSplitMs: (Number(docData.bestRoundSeconds) || 0) * 1000,
    lastSplitMs: (Number(docData.lastRoundSeconds) || 0) * 1000,
    paceMode: docData.paceMode || 'record',
    targetRounds: Number(docData.targetRounds) || 0,
    splits: Array.isArray(docData.splits) ? docData.splits : [],
    exercises,
  };
}

function toCloudPresetFields(uid, localPreset) {
  const presetId = sanitizeId(localPreset && localPreset.id, 'custom');
  return {
    id: presetId,
    ownerId: uid,
    name: String((localPreset && localPreset.name) || 'Мой WOD').trim().slice(0, 80) || 'Мой WOD',
    durationMinutes: Math.round(clampNum(localPreset && localPreset.durationMinutes, 1, 180, 20)),
    exercises: sanitizeSetupExercises(localPreset && localPreset.exercises),
  };
}

function fromCloudPreset(docData) {
  return {
    id: docData.id,
    name: docData.name,
    durationMinutes: Number(docData.durationMinutes) || 20,
    exercises: Array.isArray(docData.exercises)
      ? docData.exercises.map((e, i) => ({
          id: `ex_${i}_${Date.now()}`,
          name: e.name,
          reps: Number(e.reps) || 1,
        }))
      : [],
  };
}

// ==================== FIRESTORE OPERATIONS ====================
function canWriteCloud() {
  return !!(initialized && authReady && db && currentUser && currentUser.emailVerified);
}

async function ensureUserProfile(localSettings) {
  if (!canWriteCloud()) return null;
  const uid = currentUser.uid;
  const userPath = `users/${uid}`;
  const userRef = doc(db, 'users', uid);

  let snap;
  try {
    snap = await getDoc(userRef);
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, userPath);
  }

  if (snap.exists()) {
    profileEnsuredUid = uid;
    const data = snap.data();
    lastSettingsHash = JSON.stringify(buildUserSettingsFields(data));
    return data;
  }

  const fields = buildUserSettingsFields(localSettings);
  try {
    await setDoc(userRef, {
      ownerId: uid,
      ...fields,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    profileEnsuredUid = uid;
    lastSettingsHash = JSON.stringify(fields);
    return fields;
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, userPath);
  }
}

async function syncSettingsNow(localSettings) {
  if (!canWriteCloud()) return;
  const uid = currentUser.uid;
  const fields = buildUserSettingsFields(localSettings);
  const hash = JSON.stringify(fields);
  if (profileEnsuredUid === uid && hash === lastSettingsHash) return;

  if (profileEnsuredUid !== uid) {
    await ensureUserProfile(localSettings);
  }
  if (hash === lastSettingsHash) return;

  const userPath = `users/${uid}`;
  try {
    await updateDoc(doc(db, 'users', uid), {
      ...fields,
      updatedAt: serverTimestamp(),
    });
    lastSettingsHash = hash;
    lastSyncedAt = new Date().toISOString();
    syncStatus = 'synced';
    notifyListeners();
  } catch (error) {
    syncStatus = 'error';
    notifyListeners();
    handleFirestoreError(error, OperationType.UPDATE, userPath);
  }
}

function scheduleSettingsSync(localSettings) {
  if (!canWriteCloud()) return;
  if (settingsDebounceTimer) clearTimeout(settingsDebounceTimer);
  settingsDebounceTimer = setTimeout(() => {
    syncSettingsNow(localSettings).catch(() => {});
  }, 1500);
}

async function saveWorkoutToCloud(localRec, localSettings) {
  if (!canWriteCloud() || !localRec) return;
  const uid = currentUser.uid;
  if (profileEnsuredUid !== uid) {
    await ensureUserProfile(localSettings);
  }
  const fields = toCloudWorkoutFields(uid, localRec);
  const docId = fields.id;
  const docPath = `users/${uid}/workouts/${docId}`;
  const ref = doc(db, 'users', uid, 'workouts', docId);

  try {
    let existsInCloud = knownCloudWorkoutIds.has(docId);
    if (!existsInCloud) {
      try {
        const existingSnap = await getDoc(ref);
        if (existingSnap.exists()) {
          existsInCloud = true;
          knownCloudWorkoutIds.add(docId);
        }
      } catch (e) {}
    }

    if (existsInCloud) {
      const { id, ownerId, ...mutable } = fields;
      await updateDoc(ref, {
        ...mutable,
        updatedAt: serverTimestamp(),
      });
    } else {
      await setDoc(ref, {
        ...fields,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      knownCloudWorkoutIds.add(docId);
    }
    lastSyncedAt = new Date().toISOString();
    syncStatus = 'synced';
    notifyListeners();
  } catch (error) {
    syncStatus = 'error';
    notifyListeners();
    handleFirestoreError(error, knownCloudWorkoutIds.has(docId) ? OperationType.UPDATE : OperationType.CREATE, docPath);
  }
}

async function updateWorkoutPartialInCloud(rawId, partialReps, partialBreakdown, exercises = null) {
  if (!canWriteCloud() || !rawId) return;
  const uid = currentUser.uid;
  const docId = sanitizeId(rawId, 'wod');
  if (!knownCloudWorkoutIds.has(docId)) return;
  const docPath = `users/${uid}/workouts/${docId}`;
  try {
    const patch = {
      partialReps: Math.round(clampNum(partialReps, 0, 5000, 0)),
      partialBreakdown: sanitizePartialBreakdown(partialBreakdown),
      updatedAt: serverTimestamp(),
    };
    if (Array.isArray(exercises)) {
      patch.exercises = sanitizeRecordExercises(exercises);
    }
    await updateDoc(doc(db, 'users', uid, 'workouts', docId), patch);
    lastSyncedAt = new Date().toISOString();
    syncStatus = 'synced';
    notifyListeners();
  } catch (error) {
    syncStatus = 'error';
    notifyListeners();
    handleFirestoreError(error, OperationType.UPDATE, docPath);
  }
}

async function deleteWorkoutFromCloud(rawId) {
  if (!canWriteCloud() || !rawId) return;
  const uid = currentUser.uid;
  const docId = sanitizeId(rawId, 'wod');
  const docPath = `users/${uid}/workouts/${docId}`;
  try {
    await deleteDoc(doc(db, 'users', uid, 'workouts', docId));
    knownCloudWorkoutIds.delete(docId);
    lastSyncedAt = new Date().toISOString();
    syncStatus = 'synced';
    notifyListeners();
  } catch (error) {
    syncStatus = 'error';
    notifyListeners();
    handleFirestoreError(error, OperationType.DELETE, docPath);
  }
}

async function clearAllWorkoutsFromCloud() {
  if (!canWriteCloud()) return;
  const uid = currentUser.uid;
  const ids = new Set(knownCloudWorkoutIds);
  try {
    const wq = query(
      collection(db, 'users', uid, 'workouts'),
      where('ownerId', '==', uid),
      limit(200),
    );
    const snap = await getDocs(wq);
    snap.forEach((docSnap) => ids.add(docSnap.id));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, `users/${uid}/workouts`);
  }
  for (const docId of ids) {
    await deleteWorkoutFromCloud(docId);
  }
}

async function savePresetToCloud(localPreset, localSettings) {
  if (!canWriteCloud() || !localPreset) return;
  const uid = currentUser.uid;
  if (profileEnsuredUid !== uid) {
    await ensureUserProfile(localSettings);
  }
  const fields = toCloudPresetFields(uid, localPreset);
  const docId = fields.id;
  const docPath = `users/${uid}/presets/${docId}`;
  const ref = doc(db, 'users', uid, 'presets', docId);

  try {
    if (knownCloudPresetIds.has(docId)) {
      await updateDoc(ref, {
        name: fields.name,
        durationMinutes: fields.durationMinutes,
        exercises: fields.exercises,
        updatedAt: serverTimestamp(),
      });
    } else {
      await setDoc(ref, {
        ...fields,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      knownCloudPresetIds.add(docId);
    }
    lastSyncedAt = new Date().toISOString();
    syncStatus = 'synced';
    notifyListeners();
  } catch (error) {
    syncStatus = 'error';
    notifyListeners();
    handleFirestoreError(error, knownCloudPresetIds.has(docId) ? OperationType.UPDATE : OperationType.CREATE, docPath);
  }
}

async function deletePresetFromCloud(rawId) {
  if (!canWriteCloud() || !rawId) return;
  const uid = currentUser.uid;
  const docId = sanitizeId(rawId, 'custom');
  const docPath = `users/${uid}/presets/${docId}`;
  try {
    await deleteDoc(doc(db, 'users', uid, 'presets', docId));
    knownCloudPresetIds.delete(docId);
    lastSyncedAt = new Date().toISOString();
    syncStatus = 'synced';
    notifyListeners();
  } catch (error) {
    syncStatus = 'error';
    notifyListeners();
    handleFirestoreError(error, OperationType.DELETE, docPath);
  }
}

async function performFullSync(localData) {
  if (!canWriteCloud()) return null;
  const uid = currentUser.uid;
  syncStatus = 'syncing';
  notifyListeners();

  try {
    const cloudProfile = await ensureUserProfile(localData.settings);

    const workoutsPath = `users/${uid}/workouts`;
    let workoutsSnap;
    try {
      const wq = query(
        collection(db, 'users', uid, 'workouts'),
        where('ownerId', '==', uid),
        limit(200),
      );
      workoutsSnap = await getDocs(wq);
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, workoutsPath);
    }

    const presetsPath = `users/${uid}/presets`;
    let presetsSnap;
    try {
      const pq = query(
        collection(db, 'users', uid, 'presets'),
        where('ownerId', '==', uid),
        limit(100),
      );
      presetsSnap = await getDocs(pq);
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, presetsPath);
    }

    knownCloudWorkoutIds.clear();
    const cloudWorkouts = [];
    const cloudWorkoutSignatures = new Set();
    workoutsSnap.forEach((docSnap) => {
      const data = docSnap.data();
      knownCloudWorkoutIds.add(docSnap.id);
      const localShape = fromCloudWorkout(data);
      cloudWorkouts.push(localShape);
      cloudWorkoutSignatures.add(docSnap.id);
      cloudWorkoutSignatures.add(`${localShape.date}|${localShape.workoutName}|${localShape.completedRounds}`);
    });

    knownCloudPresetIds.clear();
    const cloudPresets = [];
    const cloudPresetNames = new Set();
    presetsSnap.forEach((docSnap) => {
      const data = docSnap.data();
      knownCloudPresetIds.add(docSnap.id);
      const localShape = fromCloudPreset(data);
      cloudPresets.push(localShape);
      cloudPresetNames.add((localShape.name || '').trim().toLowerCase());
    });

    // Push any local-only workouts up to Firestore
    const localHistory = Array.isArray(localData.history) ? localData.history : [];
    let uploadedWorkouts = 0;
    for (const rec of localHistory) {
      if (!rec || !Number.isFinite(Number(rec.completedRounds))) continue;
      const cleanId = sanitizeId(rec.id, 'wod');
      const sig = `${rec.date}|${rec.workoutName}|${rec.completedRounds}`;
      if (!cloudWorkoutSignatures.has(cleanId) && !cloudWorkoutSignatures.has(sig)) {
        await saveWorkoutToCloud({ ...rec, id: cleanId }, localData.settings);
        cloudWorkoutSignatures.add(cleanId);
        cloudWorkoutSignatures.add(sig);
        uploadedWorkouts += 1;
      }
    }

    // Push any local-only custom presets up to Firestore
    const localPresets = Array.isArray(localData.customPresets) ? localData.customPresets : [];
    let uploadedPresets = 0;
    for (const preset of localPresets) {
      if (!preset || !preset.name || !Array.isArray(preset.exercises) || preset.exercises.length === 0) continue;
      const cleanId = sanitizeId(preset.id, 'custom');
      const nameKey = preset.name.trim().toLowerCase();
      if (!knownCloudPresetIds.has(cleanId) && !cloudPresetNames.has(nameKey)) {
        await savePresetToCloud({ ...preset, id: cleanId }, localData.settings);
        cloudPresetNames.add(nameKey);
        uploadedPresets += 1;
      }
    }

    lastSyncedAt = new Date().toISOString();
    syncStatus = 'synced';
    notifyListeners();

    return {
      cloudProfile,
      cloudWorkouts,
      cloudPresets,
      uploadedWorkouts,
      uploadedPresets,
    };
  } catch (error) {
    syncStatus = 'error';
    notifyListeners();
    throw error;
  }
}

async function signInWithGoogle() {
  if (!initialized || !auth || !googleProvider) {
    const err = new Error(initError || 'Firebase ещё не инициализирован');
    err.code = 'cloud/not-initialized';
    lastError = { code: err.code, message: err.message };
    notifyListeners();
    throw err;
  }
  lastError = null;
  notifyListeners();
  try {
    const res = await signInWithPopup(auth, googleProvider);
    lastError = null;
    notifyListeners();
    return res;
  } catch (err) {
    const code = (err && err.code) || 'auth/unknown';
    if (code !== 'auth/popup-closed-by-user' && code !== 'auth/cancelled-popup-request') {
      lastError = {
        code,
        message: err instanceof Error ? err.message : String(err),
      };
      notifyListeners();
    }
    throw err;
  }
}

async function signOutGoogle() {
  if (!initialized || !auth) return;
  profileEnsuredUid = null;
  knownCloudWorkoutIds.clear();
  knownCloudPresetIds.clear();
  lastSettingsHash = '';
  syncStatus = 'idle';
  lastSyncedAt = null;
  lastError = null;
  await signOut(auth);
}

// ==================== INITIALIZATION ====================
async function initCloudSync() {
  initError = null;
  lastError = null;
  try {
    const resp = await fetch('./firebase-applet-config.json', { cache: 'no-store' });
    if (!resp.ok) throw new Error(`Конфиг Firebase недоступен (HTTP ${resp.status})`);
    const cfg = await resp.json();
    if (!cfg || !cfg.apiKey || !cfg.projectId) {
      throw new Error('Некорректный конфиг Firebase');
    }

    projectId = cfg.projectId;
    app = initializeApp(cfg);
    // CRITICAL: Always pass cfg.firestoreDatabaseId explicitly
    db = getFirestore(app, cfg.firestoreDatabaseId);
    auth = getAuth(app);
    googleProvider = new GoogleAuthProvider();
    googleProvider.setCustomParameters({ prompt: 'select_account' });
    initialized = true;

    testConnection();

    onAuthStateChanged(auth, (user) => {
      currentUser = user || null;
      authReady = true;
      if (user) {
        lastError = null;
      } else {
        profileEnsuredUid = null;
        knownCloudWorkoutIds.clear();
        knownCloudPresetIds.clear();
        syncStatus = 'idle';
      }
      notifyListeners();
    });
  } catch (err) {
    initError = err instanceof Error ? err.message : String(err);
    lastError = { code: 'cloud/init-failed', message: initError };
    authReady = true;
    notifyListeners();
  }
}

async function retryInit() {
  if (initialized) return;
  authReady = false;
  notifyListeners();
  await initCloudSync();
}

window.AMRAPCloud = {
  getState: getCloudState,
  subscribe(cb) {
    listeners.add(cb);
    cb(getCloudState());
    return () => listeners.delete(cb);
  },
  signIn: signInWithGoogle,
  signOut: signOutGoogle,
  retryInit,
  performFullSync,
  scheduleSettingsSync,
  saveWorkoutToCloud,
  updateWorkoutPartialInCloud,
  deleteWorkoutFromCloud,
  clearAllWorkoutsFromCloud,
  savePresetToCloud,
  deletePresetFromCloud,
};

window.dispatchEvent(new CustomEvent('amrap-cloud-ready'));
initCloudSync();
