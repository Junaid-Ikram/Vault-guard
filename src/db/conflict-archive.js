/**
 * VaultGuard — Conflict Archive Layer (conflict-archive.js)
 * 
 * Manages the persistent local conflict_archive in IndexedDB:
 * - Stores historical snapshots when offline conflicts are detected and resolved.
 * - 7-day retention TTL (expiresAt = detectedAt + 7 days).
 * - Deterministic resolution recording (local_won vs remote_won with reason).
 * - Querying by entityId or conflictId.
 * - Manual restore capabilities for user recovery.
 */

import {
  runTransaction,
  STORES,
} from './database.js';

export const CONFLICT_RETENTION_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

export const CONFLICT_RESOLUTION = {
  LOCAL_WON: 'local_won',
  REMOTE_WON: 'remote_won',
};

/**
 * Generates a unique conflict identifier.
 * @returns {string}
 */
function generateConflictId() {
  if (typeof crypto !== 'undefined' && crypto.randomUUID) {
    return crypto.randomUUID();
  }
  return `conflict-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
}

/**
 * Archives a conflict record into IndexedDB.
 * 
 * @param {object} params
 * @param {string} params.entityId - ID of the conflicted entry
 * @param {'entry'|'category'} [params.entityType='entry']
 * @param {object} params.localVersion - Snapshot of the local record before resolution
 * @param {object} params.remoteVersion - Snapshot of the incoming remote document
 * @param {'local_won'|'remote_won'} params.resolution - Winning resolution
 * @param {string} [params.resolutionReason=''] - Reason for decision (e.g. 'remote_higher_revision')
 * @returns {Promise<object>} The archived conflict record
 */
export async function archiveConflict({
  entityId,
  entityType = 'entry',
  localVersion,
  remoteVersion,
  resolution,
  resolutionReason = '',
}) {
  if (!entityId) {
    throw new Error('entityId is required to archive a conflict');
  }

  const now = Date.now();
  const detectedAt = new Date(now).toISOString();
  const expiresAt = now + CONFLICT_RETENTION_MS;
  const conflictId = generateConflictId();

  const conflictRecord = {
    conflictId,
    entityId,
    entityType,
    localVersion: localVersion || {},
    remoteVersion: remoteVersion || {},
    resolution: resolution || CONFLICT_RESOLUTION.REMOTE_WON,
    resolutionReason,
    detectedAt,
    expiresAt,
  };

  await runTransaction(STORES.CONFLICT_ARCHIVE, 'readwrite', (stores) => {
    stores[STORES.CONFLICT_ARCHIVE].put(conflictRecord);
  });

  return conflictRecord;
}

/**
 * Retrieves all archived conflicts, optionally filtered by entityId.
 * Sorted chronologically descending (most recent first).
 * 
 * @param {string|null} [entityId=null]
 * @returns {Promise<Array<object>>}
 */
export async function getArchivedConflicts(entityId = null) {
  return runTransaction(STORES.CONFLICT_ARCHIVE, 'readonly', (stores) => {
    return new Promise((resolve, reject) => {
      const store = stores[STORES.CONFLICT_ARCHIVE];
      let req;

      if (entityId && store.indexNames.contains('idx_entityId')) {
        const index = store.index('idx_entityId');
        req = index.getAll(entityId);
      } else {
        req = store.getAll();
      }

      req.onsuccess = () => {
        const results = req.result || [];
        // Sort descending by detectedAt
        results.sort((a, b) => new Date(b.detectedAt).getTime() - new Date(a.detectedAt).getTime());
        resolve(results);
      };
      req.onerror = () => reject(req.error);
    });
  });
}

/**
 * Retrieves a single conflict record by conflictId.
 * 
 * @param {string} conflictId 
 * @returns {Promise<object|null>}
 */
export async function getConflictById(conflictId) {
  if (!conflictId) return null;

  return runTransaction(STORES.CONFLICT_ARCHIVE, 'readonly', (stores) => {
    return new Promise((resolve, reject) => {
      const req = stores[STORES.CONFLICT_ARCHIVE].get(conflictId);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  });
}

/**
 * Purges conflict records that have exceeded the 7-day retention period.
 * 
 * @param {number} [referenceTime=Date.now()]
 * @returns {Promise<number>} Number of purged records
 */
export async function purgeExpiredConflicts(referenceTime = Date.now()) {
  return runTransaction(STORES.CONFLICT_ARCHIVE, 'readwrite', (stores) => {
    return new Promise((resolve, reject) => {
      const store = stores[STORES.CONFLICT_ARCHIVE];
      const req = store.openCursor();
      let purgedCount = 0;

      req.onsuccess = (event) => {
        const cursor = event.target.result;
        if (cursor) {
          const record = cursor.value;
          const isExpired = record.expiresAt
            ? referenceTime >= record.expiresAt
            : (referenceTime - new Date(record.detectedAt).getTime()) >= CONFLICT_RETENTION_MS;

          if (isExpired) {
            cursor.delete();
            purgedCount++;
          }
          cursor.continue();
        } else {
          resolve(purgedCount);
        }
      };
      req.onerror = () => reject(req.error);
    });
  });
}

/**
 * Retrieves the specified historical version ('local' or 'remote') from a conflict record
 * so it can be reviewed or restored by the user.
 * 
 * @param {string} conflictId 
 * @param {'local'|'remote'} [which='local'] 
 * @returns {Promise<object|null>} The entry version payload
 */
export async function restoreArchivedVersion(conflictId, which = 'local') {
  const record = await getConflictById(conflictId);
  if (!record) return null;

  return which === 'remote' ? record.remoteVersion : record.localVersion;
}

/**
 * Deletes a single conflict record by ID.
 * 
 * @param {string} conflictId 
 * @returns {Promise<void>}
 */
export async function deleteArchivedConflict(conflictId) {
  if (!conflictId) return;

  return runTransaction(STORES.CONFLICT_ARCHIVE, 'readwrite', (stores) => {
    stores[STORES.CONFLICT_ARCHIVE].delete(conflictId);
  });
}

/**
 * Clears all records from the conflict archive.
 * @returns {Promise<void>}
 */
export async function clearConflictArchive() {
  return runTransaction(STORES.CONFLICT_ARCHIVE, 'readwrite', (stores) => {
    stores[STORES.CONFLICT_ARCHIVE].clear();
  });
}
