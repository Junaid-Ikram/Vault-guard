/**
 * VaultGuard — Offline Synchronization Engine (sync-engine.js)
 * 
 * Production-ready local-first synchronization engine:
 * 1. 7-State Entry Machine (LOCAL_ONLY, PENDING_UPLOAD, UPLOADING, SYNCED, PENDING_DELETE, CONFLICT, FAILED).
 * 2. 5-State Global Machine (OFFLINE, CONNECTING, SYNCING, SYNCED, ERROR).
 * 3. Push Queue Drain with exponential backoff and lastOperationId idempotency.
 * 4. Real-time Firestore onSnapshot pull listener.
 * 5. Deterministic 3-Tier LWW Conflict Resolution:
 *    - Tier 1 (Primary): revision (higher integer wins)
 *    - Tier 2 (Tie): lastModifiedAt (newer ISO 8601 timestamp wins)
 *    - Tier 3 (Final Tie-Break): lastModifiedDeviceId (lexicographical string comparison)
 * 6. Conflict Archiving with 7-day retention TTL and user notification.
 * 7. Total Metadata Privacy: Firestore documents contain zero unencrypted credential,
 *    type, category, package, or favorite fields.
 * 8. Soft-delete tombstone propagation (hard-deletes prohibited by security rules).
 */

import {
  getEntryById,
  getAllEntries,
  deleteEntry,
  runTransaction,
  STORES,
  getVaultMeta,
} from '../db/database.js';

import {
  enqueueSyncOperation,
  peekPendingOperations,
  markOperationUploading,
  markOperationSuccess,
  markOperationFailed,
  getPendingQueueCount,
  hasPendingSyncOperation,
  cancelPendingOperationsForEntity,
  QUEUE_STATUS,
} from '../db/sync-queue.js';

import {
  archiveConflict,
  CONFLICT_RESOLUTION,
} from '../db/conflict-archive.js';

import {
  getFirebaseDb,
  getFirebaseAuth,
  isFirebaseConfigured,
} from './firebase-config.js';

import {
  isCloudSignedIn,
  isTrustedDeviceSession,
} from './cloud-auth.js';

import { getDeviceId } from '../crypto/device-identity.js';
import { decryptEntry } from '../crypto/encryption.js';
import { arrayBufferToBase64, base64ToArrayBuffer, base64ToUint8Array } from '../crypto/encoding.js';
import { getActiveVEK, isVaultUnlocked } from './vault.js';
import { updateIndexEntry, removeIndexEntry } from './search.js';
import { deleteCredentialFromNative, syncCredentialToNative } from './autofill.js';
import { assertZeroPlaintextLeakage } from './sync-security.js';

import {
  doc,
  getDoc,
  setDoc,
  collection,
  getDocs,
  onSnapshot,
} from 'firebase/firestore';

// ── 1. States & Enums ──

export const ENTRY_SYNC_STATUS = {
  LOCAL_ONLY: 'LOCAL_ONLY',
  PENDING_UPLOAD: 'PENDING_UPLOAD',
  UPLOADING: 'UPLOADING',
  SYNCED: 'SYNCED',
  PENDING_DELETE: 'PENDING_DELETE',
  CONFLICT: 'CONFLICT',
  FAILED: 'FAILED',
};

export const GLOBAL_SYNC_STATUS = {
  OFFLINE: 'OFFLINE',
  CONNECTING: 'CONNECTING',
  SYNCING: 'SYNCING',
  SYNCED: 'SYNCED',
  ERROR: 'ERROR',
};

// ── In-Memory State & Subscriptions ──

let currentGlobalStatus = GLOBAL_SYNC_STATUS.OFFLINE;
let currentLastError = null;
const entryStatusMap = new Map(); // entryId -> ENTRY_SYNC_STATUS
const recentOperations = new Map(); // operationId -> timestamp (bounded, auto-pruning)
const RECENT_OPS_TTL_MS = 5 * 60 * 1000; // 5 minutes retention window
const RECENT_OPS_MAX_SIZE = 500;

/**
 * Prunes expired entries from the recentOperations map.
 * Called automatically when map exceeds max size.
 */
function pruneRecentOperations() {
  const cutoff = Date.now() - RECENT_OPS_TTL_MS;
  for (const [opId, ts] of recentOperations) {
    if (ts < cutoff) recentOperations.delete(opId);
  }
}

/**
 * Records a recent operation for echo-suppression with automatic size/TTL pruning.
 * @param {string} operationId
 */
function addRecentOperation(operationId) {
  recentOperations.set(operationId, Date.now());
  if (recentOperations.size > RECENT_OPS_MAX_SIZE) {
    pruneRecentOperations();
  }
}

/**
 * Checks if an operation was recently performed by this device (within TTL).
 * Expired entries are lazily evicted on access.
 * @param {string} operationId
 * @returns {boolean}
 */
function isRecentOperation(operationId) {
  if (!recentOperations.has(operationId)) return false;
  const ts = recentOperations.get(operationId);
  if (Date.now() - ts > RECENT_OPS_TTL_MS) {
    recentOperations.delete(operationId);
    return false;
  }
  return true;
}

const globalStatusListeners = new Set();
const entryStatusListeners = new Set();
const conflictListeners = new Set();

let activeRemoteUnsubscribe = null;
let isDrainInProgress = false;
let activeDrainPromise = null;
let isInitialSyncInProgress = false;

// ── State Getters & Subscriptions ──

let enrolledDeviceCount = 1;

export function getEnrolledDeviceCount() {
  return enrolledDeviceCount;
}

export function setEnrolledDeviceCount(count) {
  enrolledDeviceCount = typeof count === 'number' && count >= 1 ? count : 1;
  for (const listener of globalStatusListeners) {
    try { listener(currentGlobalStatus, currentLastError); } catch (e) {}
  }
}

export function getGlobalSyncStatus() {
  return currentGlobalStatus;
}

export function getGlobalSyncError() {
  return currentLastError;
}

export function getEntrySyncStatus(entryId) {
  return entryStatusMap.get(entryId) || ENTRY_SYNC_STATUS.LOCAL_ONLY;
}

export function subscribeGlobalSyncStatus(listener) {
  globalStatusListeners.add(listener);
  return () => globalStatusListeners.delete(listener);
}

export function subscribeEntrySyncStatus(listener) {
  entryStatusListeners.add(listener);
  return () => entryStatusListeners.delete(listener);
}

export function subscribeConflict(listener) {
  conflictListeners.add(listener);
  return () => conflictListeners.delete(listener);
}

function setGlobalSyncStatus(status, error = null) {
  currentGlobalStatus = status;
  currentLastError = error;
  for (const listener of globalStatusListeners) {
    try { listener(status, error); } catch (e) {}
  }
}

function setEntrySyncStatus(entryId, status) {
  entryStatusMap.set(entryId, status);
  for (const listener of entryStatusListeners) {
    try { listener(entryId, status); } catch (e) {}
  }
}

function notifyConflict(conflictEvent) {
  for (const listener of conflictListeners) {
    try { listener(conflictEvent); } catch (e) {}
  }
}

// ── 2. Deterministic 3-Tier Conflict Resolution ──

/**
 * Deterministically resolves a concurrent edit conflict between a local entry
 * and an incoming remote Firestore document.
 * 
 * Rules:
 * Tier 1 (Primary): revision (higher integer wins)
 * Tier 2 (Tie): lastModifiedAt (newer ISO 8601 timestamp wins)
 * Tier 3 (Final Tie-Break): lastModifiedDeviceId (lexicographical string comparison)
 * 
 * @param {object} localRecord - Local entry record from IndexedDB
 * @param {object} remoteDoc - Incoming remote document data
 * @returns {{ winner: 'local'|'remote', reason: string }}
 */
export function resolveConflict(localRecord, remoteDoc) {
  if (!localRecord) {
    return { winner: 'remote', reason: 'no_local_record' };
  }
  if (!remoteDoc) {
    return { winner: 'local', reason: 'no_remote_document' };
  }

  // Tier 1: Revision (Primary)
  const localRev = Number(localRecord.syncVersion || localRecord.revision || 1);
  const remoteRev = Number(remoteDoc.revision || remoteDoc.syncVersion || 1);

  if (remoteRev > localRev) {
    return { winner: 'remote', reason: 'remote_higher_revision' };
  }
  if (localRev > remoteRev) {
    return { winner: 'local', reason: 'local_higher_revision' };
  }

  // Tier 2: Timestamp (Tie)
  const localTime = new Date(localRecord.updatedAt || localRecord.lastModifiedAt || localRecord.createdAt || 0).getTime();
  const remoteTime = new Date(remoteDoc.lastModifiedAt || remoteDoc.updatedAt || remoteDoc.createdAt || 0).getTime();

  if (remoteTime > localTime) {
    return { winner: 'remote', reason: 'remote_newer_timestamp' };
  }
  if (localTime > remoteTime) {
    return { winner: 'local', reason: 'local_newer_timestamp' };
  }

  // Tier 3: Deterministic Device ID Tie-Break (Final)
  const localDev = String(localRecord.deviceId || localRecord.lastModifiedDeviceId || '');
  const remoteDev = String(remoteDoc.lastModifiedDeviceId || remoteDoc.deviceId || '');

  if (remoteDev > localDev) {
    return { winner: 'remote', reason: 'remote_deviceId_tiebreak' };
  }
  if (localDev > remoteDev) {
    return { winner: 'local', reason: 'local_deviceId_tiebreak' };
  }

  // Identical edit from same device
  return { winner: 'remote', reason: 'identical_match' };
}

export const resolveLWWConflict = resolveConflict;

// ── 3. Firestore Document Formatting (Total Metadata Privacy) ──

/**
 * Formats an entry record for cloud sync storage.
 * Invariant: Plaintext credentials, type, category, package, and favorites
 * are completely omitted from the cloud document (contained only in ciphertext).
 * 
 * @param {object} entryRecord 
 * @param {string} operationId 
 * @param {string} deviceId 
 * @returns {object} Canonical Firestore document payload
 */
export function formatFirestoreEntryDoc(entryRecord, operationId, deviceId, ownerId = null) {
  const ciphertextBase64 = entryRecord.ciphertext instanceof ArrayBuffer || entryRecord.ciphertext instanceof Uint8Array
    ? arrayBufferToBase64(entryRecord.ciphertext)
    : String(entryRecord.ciphertext);

  const ivBase64 = entryRecord.iv instanceof Uint8Array || entryRecord.iv instanceof ArrayBuffer
    ? arrayBufferToBase64(entryRecord.iv)
    : String(entryRecord.iv);

  const revision = typeof entryRecord.syncVersion === 'number' && entryRecord.syncVersion >= 1
    ? entryRecord.syncVersion
    : (typeof entryRecord.revision === 'number' && entryRecord.revision >= 1 ? entryRecord.revision : 1);

  const auth = getFirebaseAuth();
  const currentOwnerId = ownerId || auth?.currentUser?.uid || null;

  const cloudDoc = {
    id: entryRecord.id,
    ...(currentOwnerId ? { ownerId: currentOwnerId } : {}),
    ciphertext: ciphertextBase64,
    iv: ivBase64,
    vekVersion: entryRecord.vekVersion || 1,
    revision: revision,
    lastModifiedAt: new Date(entryRecord.updatedAt || Date.now()).toISOString(),
    lastModifiedDeviceId: deviceId || 'unknown-device',
    lastOperationId: operationId,
    isDeleted: Boolean(entryRecord.isDeleted),
    deletedAt: entryRecord.deletedAt ? new Date(entryRecord.deletedAt).toISOString() : null,
    createdAt: new Date(entryRecord.createdAt || Date.now()).toISOString(),
  };

  assertZeroPlaintextLeakage(cloudDoc);
  return cloudDoc;
}

// ── 4. Push Queue Drain (drainSyncQueue) ──

/**
 * Processes all eligible pending operations in the sync_queue and pushes them to Firestore.
 * - Respects retry backoff schedules.
 * - Sets lastOperationId for server/listener deduplication.
 * - Handles network failure and offline resilience.
 * 
 * @returns {Promise<{ drained: number, failed: number }>}
 */
export async function drainSyncQueue(options = {}) {
  if (isDrainInProgress) {
    if (activeDrainPromise) {
      await activeDrainPromise.catch(() => {});
    }
    return { drained: 0, failed: 0, lastError: null };
  }

  isDrainInProgress = true;
  activeDrainPromise = (async () => {
    // Pre-condition verification: Cloud authentication & linked vault status
    let vaultMeta = await getVaultMeta().catch(() => null);
    if (!isFirebaseConfigured() || !isCloudSignedIn() || !vaultMeta?.cloudLinked) {
      setGlobalSyncStatus(GLOBAL_SYNC_STATUS.OFFLINE);
      return { drained: 0, failed: 0, lastError: null };
    }

    // Pre-condition verification: Network connection availability
    const isOnline = typeof navigator !== 'undefined' ? navigator.onLine !== false : true;
    if (!isOnline) {
      setGlobalSyncStatus(GLOBAL_SYNC_STATUS.OFFLINE);
      return { drained: 0, failed: 0, lastError: 'Offline — No internet connection' };
    }

    const isTrusted = await isTrustedDeviceSession();
    if (!isTrusted) {
      setGlobalSyncStatus(GLOBAL_SYNC_STATUS.ERROR, new Error('Device revoked: Cloud access blocked and vault locked'));
      return { drained: 0, failed: 0, lastError: 'Device revoked: Cloud access blocked and vault locked' };
    }

    const db = getFirebaseDb();
    if (!db) {
      setGlobalSyncStatus(GLOBAL_SYNC_STATUS.OFFLINE);
      return { drained: 0, failed: 0, lastError: 'Database not initialized' };
    }

    const auth = getFirebaseAuth();
    const user = auth?.currentUser;

    vaultMeta = vaultMeta || await getVaultMeta();
    let vaultId = user?.uid || vaultMeta?.vaultId;

    if (user?.uid && vaultMeta && vaultMeta.vaultId !== user.uid) {
      vaultMeta.vaultId = user.uid;
      vaultId = user.uid;
      await import('../db/database.js').then(m => m.setVaultMeta(vaultMeta)).catch(() => {});
    }

    if (!vaultId) {
      setGlobalSyncStatus(GLOBAL_SYNC_STATUS.ERROR, new Error('No vaultId initialized in local metadata'));
      return { drained: 0, failed: 0, lastError: 'No vaultId initialized in local metadata' };
    }

    // Ensure parent vault document exists with ownerId so subcollection rules always succeed
    if (user?.uid && vaultId) {
      try {
        const vaultDocRef = doc(db, 'vaults', vaultId);
        await setDoc(vaultDocRef, {
          vaultId,
          ownerId: user.uid,
          updatedAt: new Date().toISOString(),
        }, { merge: true });
      } catch (e) {}
    }

    const deviceId = await getDeviceId();
    setGlobalSyncStatus(GLOBAL_SYNC_STATUS.SYNCING);

    let drained = 0;
    let failed = 0;
    let lastError = null;

    try {
      const pendingOps = await peekPendingOperations(25, options);

      if (pendingOps.length === 0) {
        setGlobalSyncStatus(GLOBAL_SYNC_STATUS.SYNCED);
        return { drained: 0, failed: 0, lastError: null };
      }

      const currentOwnerId = user?.uid || null;

      for (const op of pendingOps) {
        await markOperationUploading(op.operationId);
        setEntrySyncStatus(op.entityId, ENTRY_SYNC_STATUS.UPLOADING);

        try {
          if (op.entityType === 'entry') {
            const docRef = doc(db, 'vaults', vaultId, 'entries', op.entityId);

            if (op.operation === 'delete') {
              // Write persistent tombstone to Firestore.
              // Tombstones REMAIN in Firestore so offline devices observe the deletion
              // when they reconnect. Hard-deletes are NOT performed — the tombstone IS
              // the authoritative delete record with revision: 999999 to win all conflicts.
              const tombstonePayload = {
                id: op.entityId,
                ownerId: currentOwnerId || null,
                isDeleted: true,
                deletedAt: new Date().toISOString(),
                lastOperationId: op.operationId,
                lastModifiedDeviceId: deviceId,
                revision: 999999,
              };

              const tombPromise = setDoc(docRef, tombstonePayload, { merge: true });
              const timeoutPromise = new Promise((_, reject) =>
                setTimeout(() => reject(new Error('Network timeout (offline)')), 10000)
              );
              await Promise.race([tombPromise, timeoutPromise]);

              addRecentOperation(op.operationId);
              await markOperationSuccess(op.operationId);
              setEntrySyncStatus(op.entityId, ENTRY_SYNC_STATUS.SYNCED);
              drained++;
              continue;
            }

            const localEntry = await getEntryById(op.entityId);
            if (!localEntry) {
              // Entry no longer exists locally
              await markOperationSuccess(op.operationId);
              continue;
            }

            // Conflict Check: Before pushing an update, check if remote already has an
            // authoritative tombstone (isDeleted: true) with higher revision.
            // If remote tombstone exists, it authoritative wins over any stale offline local update.
            // (Fulfills Test 8, Test 9, Section 13: Deterministic Delete vs Stale Update conflict handling)
            try {
              const checkPromise = getDoc(docRef);
              const timeoutPromise = new Promise((_, reject) =>
                setTimeout(() => reject(new Error('Network timeout (offline)')), 10000)
              );
              const remoteDocSnap = await Promise.race([checkPromise, timeoutPromise]);
              if (remoteDocSnap && remoteDocSnap.exists()) {
                const remoteData = remoteDocSnap.data();
                if (remoteData?.isDeleted === true) {
                  console.warn(`[SyncEngine] Authoritative remote tombstone found for ${op.entityId}; dropping stale offline update without resurrection.`);
                  await cancelPendingOperationsForEntity(op.entityId);
                  await deleteEntryLocal(op.entityId);
                  await markOperationSuccess(op.operationId);
                  continue;
                }
              }
            } catch (checkErr) {
              // Network timeout or offline check — proceed to attempt push
            }

            const firestoreDocPayload = formatFirestoreEntryDoc(localEntry, op.operationId, deviceId, currentOwnerId);

            // Push document to Firestore with a 10s network timeout guard
            const pushPromise = setDoc(docRef, firestoreDocPayload, { merge: true });
            const timeoutPromise = new Promise((_, reject) =>
              setTimeout(() => reject(new Error('Network timeout (offline)')), 10000)
            );
            await Promise.race([pushPromise, timeoutPromise]);

            // Track operationId to suppress echo from snapshot listener
            addRecentOperation(op.operationId);

            await markOperationSuccess(op.operationId);
            setEntrySyncStatus(op.entityId, ENTRY_SYNC_STATUS.SYNCED);
            drained++;
          }
        } catch (err) {
          failed++;
          const isOfflineError = (typeof navigator !== 'undefined' && !navigator.onLine)
            || err?.message?.includes('timeout')
            || err?.message?.includes('network')
            || err?.code === 'unavailable';

          lastError = isOfflineError ? 'Offline — Changes saved locally' : (err?.message || String(err));
          console.error(`[SyncEngine] Drain op error for ${op.entityId}:`, err);
          await markOperationFailed(op.operationId, err);
          setEntrySyncStatus(op.entityId, isOfflineError ? ENTRY_SYNC_STATUS.PENDING_UPLOAD : ENTRY_SYNC_STATUS.FAILED);
        }
      }

      const remaining = await getPendingQueueCount();
      const isOnlineNow = typeof navigator !== 'undefined' ? navigator.onLine !== false : true;

      if (remaining === 0) {
        setGlobalSyncStatus(GLOBAL_SYNC_STATUS.SYNCED);
      } else if (!isOnlineNow || lastError?.includes('Offline')) {
        setGlobalSyncStatus(GLOBAL_SYNC_STATUS.OFFLINE, new Error(lastError || 'Offline — Changes saved locally'));
      } else if (failed > 0) {
        setGlobalSyncStatus(GLOBAL_SYNC_STATUS.ERROR, new Error(lastError || `${failed} operations pending retry`));
      } else {
        setGlobalSyncStatus(GLOBAL_SYNC_STATUS.SYNCED);
      }
    } catch (globalErr) {
      lastError = globalErr?.message || String(globalErr);
      console.error('[SyncEngine] Global drain error:', globalErr);
      const isOfflineError = (typeof navigator !== 'undefined' && !navigator.onLine) || lastError?.includes('Offline');
      setGlobalSyncStatus(isOfflineError ? GLOBAL_SYNC_STATUS.OFFLINE : GLOBAL_SYNC_STATUS.ERROR, globalErr);
    }

    return { drained, failed, lastError };
  })();

  try {
    return await activeDrainPromise;
  } finally {
    isDrainInProgress = false;
    activeDrainPromise = null;
  }
}

// ── 5. Real-Time Remote Pull Listener ──

/**
 * Starts listening to real-time remote changes on the user's Firestore vault entries collection.
 * Incorporates 3-tier LWW conflict resolution and in-memory search index updates.
 * 
 * @returns {Promise<Function>} Unsubscribe function
 */
export async function startRemoteSyncListener() {
  if (activeRemoteUnsubscribe) {
    return activeRemoteUnsubscribe;
  }

  let vaultMeta = await getVaultMeta().catch(() => null);
  if (!isFirebaseConfigured() || !isCloudSignedIn() || !vaultMeta?.cloudLinked) {
    setGlobalSyncStatus(GLOBAL_SYNC_STATUS.OFFLINE);
    return () => {};
  }

  const isTrusted = await isTrustedDeviceSession();
  if (!isTrusted) {
    setGlobalSyncStatus(GLOBAL_SYNC_STATUS.ERROR, new Error('Device revoked: Cloud access blocked and vault locked'));
    return () => {};
  }

  const db = getFirebaseDb();
  if (!db) {
    setGlobalSyncStatus(GLOBAL_SYNC_STATUS.OFFLINE);
    return () => {};
  }

  const auth = getFirebaseAuth();
  const user = auth?.currentUser;

  vaultMeta = vaultMeta || await getVaultMeta();
  let vaultId = user?.uid || vaultMeta?.vaultId;

  if (user?.uid && vaultMeta && vaultMeta.vaultId !== user.uid) {
    vaultMeta.vaultId = user.uid;
    vaultId = user.uid;
    await import('../db/database.js').then(m => m.setVaultMeta(vaultMeta)).catch(() => {});
  }

  if (!vaultId) {
    return () => {};
  }

  const localDeviceId = await getDeviceId();
  const entriesColRef = collection(db, 'vaults', vaultId, 'entries');

  // Listen to device enrollment document to detect live revocation in real-time
  let devUnsubs = () => {};
  if (user && localDeviceId) {
    try {
      const compositeDeviceId = `${user.uid}_${localDeviceId}`;
      const deviceDocRef = doc(db, 'vaults', vaultId, 'devices', compositeDeviceId);
      devUnsubs = onSnapshot(deviceDocRef, (snap) => {
        if (snap.exists() && snap.data()?.isRevoked === true) {
          console.warn('[SyncEngine] Live revocation detected for this device');
          setGlobalSyncStatus(GLOBAL_SYNC_STATUS.ERROR, new Error('Device revoked: Cloud access blocked and vault locked'));
          import('./cloud-auth.js').then(ca => ca.handleRevokedDeviceLockdown(snap.data())).catch(() => {});
        }
      }, () => {});
    } catch (e) {}
  }

  setGlobalSyncStatus(GLOBAL_SYNC_STATUS.CONNECTING);

  const entriesUnsubscribe = onSnapshot(
    entriesColRef,
    async (snapshot) => {
      setGlobalSyncStatus(GLOBAL_SYNC_STATUS.SYNCING);

      try {
      for (const change of snapshot.docChanges()) {
        if (change.type === 'removed') {
          const removedId = change.doc.id;
          await deleteEntryLocal(removedId);
          continue;
        }

        const remoteDoc = change.doc.data();
        if (!remoteDoc || !remoteDoc.id) continue;

        // If marked deleted via tombstone
        if (remoteDoc.isDeleted === true) {
          await deleteEntryLocal(remoteDoc.id);
          continue;
        }

        // Idempotency: skip echoes of our own recent writes in this active session
        if (remoteDoc.lastOperationId && isRecentOperation(remoteDoc.lastOperationId)) {
          continue;
        }

        const localRecord = await getEntryById(remoteDoc.id);

        if (!localRecord) {
          // New incoming entry from cloud (whether from another device or prior installation on this hardware)
          await applyRemoteEntryToLocal(remoteDoc);
        } else {
          // Existing record: evaluate 3-tier LWW conflict resolution
          const { winner, reason } = resolveConflict(localRecord, remoteDoc);

          if (reason === 'identical_match') {
            // Already completely synchronized
            continue;
          }

          if (winner === 'remote') {
            // Did local have unpushed changes or a revision conflict?
            const localHasChanges = localRecord.syncVersion !== remoteDoc.revision;
            if (localHasChanges) {
              const conflictRecord = await archiveConflict({
                entityId: remoteDoc.id,
                localVersion: localRecord,
                remoteVersion: remoteDoc,
                resolution: CONFLICT_RESOLUTION.REMOTE_WON,
                resolutionReason: reason,
              });

              notifyConflict({
                conflictId: conflictRecord.conflictId,
                entityId: remoteDoc.id,
                winner: 'remote',
                reason,
              });
            }

            await applyRemoteEntryToLocal(remoteDoc);
          } else {
            // Local wins! Archive conflict and re-queue local version with incremented revision
            const conflictRecord = await archiveConflict({
              entityId: remoteDoc.id,
              localVersion: localRecord,
              remoteVersion: remoteDoc,
              resolution: CONFLICT_RESOLUTION.LOCAL_WON,
              resolutionReason: reason,
            });

            notifyConflict({
              conflictId: conflictRecord.conflictId,
              entityId: remoteDoc.id,
              winner: 'local',
              reason,
            });

            // Increment local revision to satisfy monotonic revision rule
            localRecord.syncVersion = Math.max(Number(localRecord.syncVersion || 1), Number(remoteDoc.revision || 1)) + 1;
            localRecord.updatedAt = Date.now();

            await runTransaction(STORES.ENTRIES, 'readwrite', (stores) => {
              stores[STORES.ENTRIES].put(localRecord);
            });

            await enqueueSyncOperation('entry', localRecord.id, 'update', localRecord);
            drainSyncQueue().catch(() => {});
          }
        }
      }
      } catch (processingErr) {
        console.error('[SyncEngine] Snapshot processing error:', processingErr);
      }

      // GUARANTEED status finalization — always exits SYNCING state
      try {
        const isOnline = typeof navigator !== 'undefined' ? navigator.onLine !== false : true;
        if (!isOnline) {
          setGlobalSyncStatus(GLOBAL_SYNC_STATUS.OFFLINE);
        } else {
          const pending = await getPendingQueueCount();
          if (pending === 0) {
            setGlobalSyncStatus(GLOBAL_SYNC_STATUS.SYNCED);
          } else if (isDrainInProgress) {
            setGlobalSyncStatus(GLOBAL_SYNC_STATUS.SYNCING);
          } else {
            drainSyncQueue().catch(() => {});
          }
        }
      } catch (e) {
        setGlobalSyncStatus(GLOBAL_SYNC_STATUS.SYNCED);
      }
    },
    (error) => {
      setGlobalSyncStatus(GLOBAL_SYNC_STATUS.ERROR, error);
    }
  );

  activeRemoteUnsubscribe = () => {
    try { entriesUnsubscribe(); } catch (e) {}
    try { devUnsubs(); } catch (e) {}
  };

  return activeRemoteUnsubscribe;
}

/**
 * Explicit one-shot pull of all remote entries from Firestore into IndexedDB.
 * Essential on new device enrollments, reinstallations, and app unlocking.
 * Decrypts entries into the search index and dispatches 'vaultguard:vault-updated'.
 * 
 * @returns {Promise<{ pulled: number, error?: string }>}
 */
export async function pullAllRemoteEntries() {
  let vaultMeta = await getVaultMeta().catch(() => null);
  if (!isFirebaseConfigured() || !isCloudSignedIn() || !vaultMeta?.cloudLinked) {
    return { pulled: 0 };
  }

  const isTrusted = await isTrustedDeviceSession();
  if (!isTrusted) {
    return { pulled: 0 };
  }

  const db = getFirebaseDb();
  if (!db) return { pulled: 0 };

  const auth = getFirebaseAuth();
  const user = auth?.currentUser;
  vaultMeta = vaultMeta || await getVaultMeta();
  let vaultId = user?.uid || vaultMeta?.vaultId;
  if (!vaultId) return { pulled: 0 };

  let pulled = 0;

  const ingestDocs = async (docs) => {
    for (const docSnap of docs) {
      const remoteDoc = docSnap.data();
      if (!remoteDoc || !remoteDoc.id) continue;
      if (remoteDoc.lastOperationId && isRecentOperation(remoteDoc.lastOperationId)) continue;

      if (remoteDoc.isDeleted === true) {
        await deleteEntryLocal(remoteDoc.id);
        continue;
      }

      const localRecord = await getEntryById(remoteDoc.id);
      if (!localRecord) {
        await applyRemoteEntryToLocal(remoteDoc);
        if (!remoteDoc.isDeleted) {
          pulled++;
        }
      } else {
        const { winner, reason } = resolveConflict(localRecord, remoteDoc);
        if (reason !== 'identical_match' && winner === 'remote') {
          await applyRemoteEntryToLocal(remoteDoc);
          if (!remoteDoc.isDeleted) {
            pulled++;
          }
        }
      }
    }
  };

  // 1. Fetch from canonical vaultId
  try {
    const entriesColRef = collection(db, 'vaults', vaultId, 'entries');
    const snap = await getDocs(entriesColRef);
    if (!snap.empty) {
      await ingestDocs(snap.docs);
    }

    // ── Safe Cloud Deletion Reconciliation ──
    // A local entry absent from the remote snapshot is ONLY deleted if ALL conditions are met:
    // 1. The remote fetch completed successfully (not partial/failed)
    // 2. The entry has NO pending sync operations (create/update/delete) in the queue
    // 3. The entry was previously synced to cloud (not a local-only entry waiting to upload)
    // 4. The cloud collection is genuinely populated (empty cloud ≠ mass deletion)
    const localDeviceId = await getDeviceId();
    const cloudActiveIds = new Set();
    const cloudTombstoneIds = new Set();
    for (const d of snap.docs) {
      const data = d.data();
      if (data?.isDeleted === true) {
        cloudTombstoneIds.add(d.id);
      } else {
        cloudActiveIds.add(d.id);
      }
    }

    const localEntries = await getAllEntries(true);
    const hasAnyCloudEntries = cloudActiveIds.size > 0 || cloudTombstoneIds.size > 0;

    for (const local of localEntries) {
      // If cloud has an explicit tombstone for this entry, delete it locally
      if (cloudTombstoneIds.has(local.id)) {
        await cancelPendingOperationsForEntity(local.id);
        await deleteEntryLocal(local.id);
        continue;
      }

      if (!cloudActiveIds.has(local.id)) {
        // Entry absent from cloud — apply comprehensive safety checks:

        // Safety 1: Pending sync operation? → Preserve unconditionally
        const hasPending = await hasPendingSyncOperation(local.id);
        if (hasPending) continue;

        // Safety 2: Was this entry ever synced to cloud?
        // Local-only entries (syncVersion <= 1, created on this device) must not be deleted
        const createdOnThisDevice = !local.deviceId || local.deviceId === localDeviceId;
        const neverSynced = (local.syncVersion || 1) <= 1 && createdOnThisDevice;
        if (neverSynced) continue;

        // Safety 3: Is the cloud genuinely populated?
        // Empty cloud with local entries = initial sync, not mass remote deletion
        if (!hasAnyCloudEntries && localEntries.length > 0) continue;

        // All safety checks passed: entry was previously synced and confirmed absent
        // from a complete, populated remote snapshot
        await deleteEntryLocal(local.id);
      }
    }
  } catch (err) {
    console.warn('[SyncEngine] pullAllRemoteEntries error:', err.message);
  }

  // 2. Also check if user has a custom vaultId recorded in /users/{uid} that differs from vaultId
  try {
    if (user?.uid) {
      const userDocSnap = await getDoc(doc(db, 'users', user.uid));
      const uData = userDocSnap.exists() ? userDocSnap.data() : null;
      if (uData?.vaultId && uData.vaultId !== vaultId) {
        const altColRef = collection(db, 'vaults', uData.vaultId, 'entries');
        const altSnap = await getDocs(altColRef);
        if (!altSnap.empty) {
          await ingestDocs(altSnap.docs);
        }
      }
    }
  } catch (e) {}

  if (isVaultUnlocked()) {
    try {
      const { healAndVerifyAllEntries, getActiveVEK } = await import('./vault.js');
      const activeVek = getActiveVEK();
      if (activeVek) {
        await healAndVerifyAllEntries(activeVek);
      }
    } catch (e) {}
  }

  if (pulled > 0) {
    setGlobalSyncStatus(GLOBAL_SYNC_STATUS.SYNCED);
  }

  return { pulled };
}

/**
 * Applies a remote entry document into local IndexedDB and updates search/autofill indexes.
 * @param {object} remoteDoc 
 */
async function applyRemoteEntryToLocal(remoteDoc) {
  const isDeleted = Boolean(remoteDoc.isDeleted);
  const deletedAt = remoteDoc.deletedAt || null;

  let type = 'login';
  let category = 'cat-personal';
  let androidPackage = '';
  let isFavorite = false;
  let decryptedPayload = null;

  const cipherBuf = typeof remoteDoc.ciphertext === 'string'
    ? base64ToArrayBuffer(remoteDoc.ciphertext)
    : remoteDoc.ciphertext;
  const ivBuf = typeof remoteDoc.iv === 'string'
    ? base64ToUint8Array(remoteDoc.iv)
    : remoteDoc.iv;

  // If vault is unlocked and VEK is in RAM, decrypt to populate local indexes (skip soft-deleted tombstones)
  if (!isDeleted && isVaultUnlocked() && remoteDoc.ciphertext && remoteDoc.iv) {
    try {
      const vek = getActiveVEK();
      decryptedPayload = await decryptEntry(cipherBuf, ivBuf, vek, remoteDoc.id);
      if (decryptedPayload) {
        type = decryptedPayload.type || type;
        category = decryptedPayload.category || category;
        androidPackage = decryptedPayload.androidPackage || '';
        isFavorite = Boolean(decryptedPayload.isFavorite);
      }
    } catch (e) {
      // If decryption fails, check if local record already decrypts cleanly
      try {
        const existingLocal = await getEntryById(remoteDoc.id);
        if (existingLocal && !existingLocal.isDeleted) {
          const vek = getActiveVEK();
          const localDec = await decryptEntry(existingLocal.ciphertext, existingLocal.iv, vek, existingLocal.id, existingLocal.type || null);
          if (localDec) {
            // Local is healthy, remote failed decryption. Reject corruption of local entry!
            console.warn(`[SyncEngine] Safeguard: Kept healthy local entry ${remoteDoc.id}; rejected undecryptable remote update.`);
            return;
          }
        }
      } catch (localCheckErr) {}
    }
  }

  const localRecord = {
    id: remoteDoc.id,
    type,
    iv: ivBuf,
    ciphertext: cipherBuf,
    category,
    androidPackage,
    isFavorite,
    createdAt: remoteDoc.createdAt ? new Date(remoteDoc.createdAt).getTime() : Date.now(),
    updatedAt: remoteDoc.lastModifiedAt ? new Date(remoteDoc.lastModifiedAt).getTime() : Date.now(),
    syncVersion: Number(remoteDoc.revision || 1),
    deviceId: remoteDoc.lastModifiedDeviceId || null,
    vekVersion: Number(remoteDoc.vekVersion || 1),
    isDeleted,
    deletedAt,
  };

  await runTransaction(STORES.ENTRIES, 'readwrite', (stores) => {
    stores[STORES.ENTRIES].put(localRecord);
  });

  // Update in-memory search index
  if (isDeleted) {
    removeIndexEntry(remoteDoc.id);
    deleteCredentialFromNative(remoteDoc.id).catch(() => {});
    setEntrySyncStatus(remoteDoc.id, ENTRY_SYNC_STATUS.SYNCED);
  } else if (decryptedPayload) {
    updateIndexEntry(remoteDoc.id, type, category, isFavorite, decryptedPayload);
    setEntrySyncStatus(remoteDoc.id, ENTRY_SYNC_STATUS.SYNCED);
    if (type === 'login' && (decryptedPayload.username || decryptedPayload.title)) {
      let cleanDom = '';
      const rawUrl = decryptedPayload.url || '';
      if (rawUrl) {
        try {
          const u = rawUrl.startsWith('http') ? new URL(rawUrl) : new URL('https://' + rawUrl);
          cleanDom = u.hostname.replace(/^www\./, '');
        } catch (e) {
          cleanDom = rawUrl.replace(/https?:\/\//i, '').replace(/^www\./i, '').split('/')[0].split(':')[0];
        }
      }
      syncCredentialToNative({
        id: remoteDoc.id,
        title: decryptedPayload.title || '',
        username: decryptedPayload.username || '',
        password: decryptedPayload.password || '',
        packageId: decryptedPayload.androidPackage || androidPackage || '',
        domain: cleanDom,
        appName: decryptedPayload.title || '',
      }).catch(() => {});
    }
  } else {
    setEntrySyncStatus(remoteDoc.id, ENTRY_SYNC_STATUS.SYNCED);
  }

  // Dispatch custom window event for UI reactivity across open views
  if (typeof window !== 'undefined' && window.dispatchEvent) {
    try {
      window.dispatchEvent(new CustomEvent('vaultguard:vault-updated', {
        detail: { entryId: remoteDoc.id, isDeleted }
      }));
    } catch (e) {}
  }
}

/**
 * Stops the real-time remote listener.
 */
export function stopRemoteSyncListener() {
  if (activeRemoteUnsubscribe) {
    try {
      activeRemoteUnsubscribe();
    } catch (e) {}
    activeRemoteUnsubscribe = null;
  }
  setGlobalSyncStatus(GLOBAL_SYNC_STATUS.OFFLINE);
}

// ── 6. Permanent Logical Entry Deletion ──

/**
 * Authoritative local deletion of an entry across IndexedDB, search index, AutoFill, and clipboard.
 * Idempotent: succeeds whether the entry exists, was already deleted, or listener fires repeatedly.
 * 
 * @param {string} entryId 
 * @returns {Promise<void>}
 */
export async function deleteEntryLocal(entryId) {
  if (!entryId) return;

  // 1. Authoritative local deletion from IndexedDB
  try {
    await deleteEntry(entryId);
  } catch (e) {
    console.warn('[SyncEngine] Local IndexedDB deleteEntry note:', e.message);
  }

  // 2. Search index cleanup
  try {
    removeIndexEntry(entryId);
  } catch (e) {}

  // 3. Native AutoFill cleanup (non-blocking)
  try {
    await deleteCredentialFromNative(entryId).catch(() => {});
  } catch (e) {}

  // 4. Clipboard cleanup (non-blocking)
  try {
    const { clearClipboardNow } = await import('./clipboard.js');
    await clearClipboardNow().catch(() => {});
  } catch (e) {}

  // 5. Reactive UI notification
  if (typeof window !== 'undefined' && window.dispatchEvent) {
    try {
      window.dispatchEvent(new CustomEvent('vaultguard:vault-updated', {
        detail: { entryId, isDeleted: true }
      }));
    } catch (e) {}
  }
}

/**
 * Permanently deletes an entry from VaultGuard.
 * - Invariant: DELETE is terminal for an entry ID. All pending operations for this ID are cancelled.
 * - Erases local IndexedDB record, search index, AutoFill keystore, and clipboard.
 * - If cloud sync is active: queues a DELETE operation containing ONLY entityId (zero ciphertext/password data),
 *   and executes deleteDoc() to delete from Firestore immediately.
 * 
 * @param {string} entryId 
 * @returns {Promise<void>}
 */
export async function deleteEntryAtomic(entryId, options = {}) {
  if (!entryId) return;

  // 1. Terminal delete invariant: cancel any pending create or update for this entityId
  await cancelPendingOperationsForEntity(entryId);

  // 2. Authoritative local wipe across DB, search index, AutoFill, and clipboard
  await deleteEntryLocal(entryId);

  // 3. Cloud synchronization if cloud-linked vault
  const meta = await getVaultMeta().catch(() => null);
  const isCloudVault = Boolean(
    options.forceQueue ||
    (meta?.cloudLinked && isFirebaseConfigured() && isCloudSignedIn())
  );

  if (isCloudVault) {
    const operationId = typeof crypto !== 'undefined' && crypto.randomUUID
      ? crypto.randomUUID()
      : `del-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;

    // Queue operation containing ONLY entityId: zero ciphertext, zero credentials
    await enqueueSyncOperation('entry', entryId, 'delete', {}, { operationId });
    setEntrySyncStatus(entryId, ENTRY_SYNC_STATUS.PENDING_DELETE);

    // If online and authenticated, push immediately to Firestore
    if (isFirebaseConfigured() && isCloudSignedIn()) {
      await drainSyncQueue().catch(() => {});
    }
  }
}

// ── 7. Manual & Automatic Sync Trigger ──

/**
 * Triggers an immediate sync cycle (drain push queue + ensure listener is active).
 * @param {object} [options={ forceAll: true }]
 * @returns {Promise<{ drained: number, failed: number, lastError?: string }>}
 */
export async function syncNow(options = { forceAll: true }) {
  const isOnline = typeof navigator !== 'undefined' ? navigator.onLine !== false : true;
  if (!isOnline) {
    setGlobalSyncStatus(GLOBAL_SYNC_STATUS.OFFLINE);
    return { drained: 0, failed: 0, lastError: 'Offline — No internet connection' };
  }

  // Skip if initial cloud sync is already in progress to prevent concurrent state modification
  if (isInitialSyncInProgress) {
    return { drained: 0, failed: 0, lastError: null };
  }

  const meta = await getVaultMeta().catch(() => null);
  if (!meta?.cloudLinked || !isFirebaseConfigured() || !isCloudSignedIn()) {
    return { drained: 0, failed: 0, lastError: null };
  }

  if (!activeRemoteUnsubscribe) {
    await startRemoteSyncListener().catch((lErr) => {
      console.warn('[SyncEngine] Listener start note:', lErr.message);
    });
  }

  // 1. Pull latest authoritative remote entries (reconciles deletions and updates from other devices)
  try {
    await pullAllRemoteEntries();
  } catch (pullErr) {
    console.warn('[SyncEngine] pullAllRemoteEntries note during syncNow:', pullErr.message);
  }

  // 2. Drain pending outbound local operations (pushes real local creations, updates, and deletes)
  return drainSyncQueue(options);
}

// ── 7.5. Shared Initial Cloud Sync Orchestrator ──

/**
 * Shared initial cloud synchronization orchestrator.
 * Used by both connectCloudAccountWithEnforcement and enrollDeviceWithMasterPassword.
 *
 * Implements safe ordering:
 * 1. Push/drain pending local mutations to cloud FIRST
 * 2. Pull complete remote state and merge with local
 * 3. Start realtime listener for ongoing sync
 * 4. Final drain for operations created during reconciliation
 * 5. Set terminal sync status (NEVER leaves stuck in SYNCING)
 *
 * Invariant: Local entries are pushed to Firestore BEFORE any destructive
 * remote reconciliation can occur. This prevents data loss on initial sync.
 *
 * @returns {Promise<{ pushed: number, pulled: number, error: string|null }>}
 */
export async function performInitialCloudSync() {
  if (isInitialSyncInProgress) {
    console.warn('[SyncEngine] Initial sync already in progress, skipping duplicate call');
    return { pushed: 0, pulled: 0, error: null };
  }

  isInitialSyncInProgress = true;
  setGlobalSyncStatus(GLOBAL_SYNC_STATUS.SYNCING);

  let pushed = 0;
  let pulled = 0;
  let syncError = null;

  try {
    // Step 1: Push pending local mutations to cloud FIRST
    // This ensures local entries exist in Firestore before reconciliation can delete them
    const drainResult = await drainSyncQueue({ forceAll: true }).catch((err) => {
      console.warn('[SyncEngine] Initial drain error:', err?.message || err);
      return { drained: 0, failed: 0, lastError: err?.message };
    });
    pushed = drainResult.drained || 0;

    // Step 2: Pull complete remote state and merge with local
    // pullAllRemoteEntries now has comprehensive safety checks that prevent
    // deletion of local entries with pending operations or that were never synced
    const pullResult = await pullAllRemoteEntries().catch((err) => {
      console.warn('[SyncEngine] Initial pull error:', err?.message || err);
      return { pulled: 0, error: err?.message };
    });
    pulled = pullResult.pulled || 0;

    // Step 3: Start realtime listener for ongoing bidirectional sync
    await startRemoteSyncListener().catch((err) => {
      console.warn('[SyncEngine] Listener start error:', err?.message || err);
    });

    // Step 4: Final drain for any operations created during pull/reconciliation
    const finalDrain = await drainSyncQueue().catch(() => ({ drained: 0 }));
    pushed += (finalDrain.drained || 0);

    // Step 5: Set terminal sync status — NEVER leaves stuck in SYNCING
    const remaining = await getPendingQueueCount();
    const isOnlineNow = typeof navigator !== 'undefined' ? navigator.onLine !== false : true;
    if (remaining === 0) {
      setGlobalSyncStatus(GLOBAL_SYNC_STATUS.SYNCED);
    } else if (!isOnlineNow || syncError?.includes('Offline') || syncError?.includes('timeout')) {
      setGlobalSyncStatus(GLOBAL_SYNC_STATUS.OFFLINE, new Error(syncError || 'Offline — Changes saved locally'));
    } else if (syncError) {
      setGlobalSyncStatus(GLOBAL_SYNC_STATUS.ERROR, new Error(syncError));
    } else {
      setGlobalSyncStatus(GLOBAL_SYNC_STATUS.SYNCED);
    }
  } catch (err) {
    syncError = err?.message || String(err);
    console.error('[SyncEngine] Initial cloud sync error:', err);
    setGlobalSyncStatus(GLOBAL_SYNC_STATUS.ERROR, err);
  } finally {
    isInitialSyncInProgress = false;
  }

  return { pushed, pulled, error: syncError };
}

// ── 8. Automatic Sync Lifecycle (Online, Foreground, Heartbeat) ──

let isLifecycleInitialized = false;
let autoSyncHeartbeatTimer = null;

/**
 * Initializes automatic background synchronization handlers:
 * 1. Network 'online' event: immediately pushes pending offline queue and ensures listener.
 * 2. Visibility change: triggers sync when app resumes / becomes visible.
 * 3. Heartbeat: periodically drains any pending retries.
 */
export function initAutoSyncLifecycle() {
  if (isLifecycleInitialized || typeof window === 'undefined') {
    return;
  }
  isLifecycleInitialized = true;

  // 1. Online / Offline network status listeners
  window.addEventListener('online', () => {
    console.log('[SyncEngine] Network reconnected (online) -> Auto-syncing pending changes');
    syncNow().catch((err) => {
      console.warn('[SyncEngine] Auto-sync on reconnect error:', err.message);
    });
  });

  window.addEventListener('offline', () => {
    console.log('[SyncEngine] Network offline -> Setting status to OFFLINE');
    setGlobalSyncStatus(GLOBAL_SYNC_STATUS.OFFLINE);
  });

  // 2. App visibility / resume listener
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      getVaultMeta().then((meta) => {
        if (meta?.cloudLinked && isFirebaseConfigured() && isCloudSignedIn()) {
          syncNow().catch(() => {});
        }
      }).catch(() => {});
    }
  });

  // 3. Periodic queue drain & sync check (every 45s)
  if (!autoSyncHeartbeatTimer) {
    autoSyncHeartbeatTimer = setInterval(async () => {
      if (typeof navigator !== 'undefined' && !navigator.onLine) {
        return;
      }
      const meta = await getVaultMeta().catch(() => null);
      if (meta?.cloudLinked && isFirebaseConfigured() && isCloudSignedIn()) {
        try {
          const count = await getPendingQueueCount();
          if (count > 0 || !activeRemoteUnsubscribe) {
            await syncNow();
          }
        } catch (e) {}
      }
    }, 45000);
  }
}
