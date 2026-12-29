/**
 * VaultGuard — Offline Synchronization Queue Layer (sync-queue.js)
 * 
 * Manages the persistent local sync_queue in IndexedDB:
 * - Enqueue create/update/delete operations with stable, unique operationIds.
 * - Peek pending operations for the sync engine (FIFO order).
 * - Retry tracking with exponential backoff (2^retryCount seconds, max 5 minutes).
 * - Zero plaintext passwords, secrets, or notes in queue payloads.
 */

import {
  openDatabase,
  runTransaction,
  STORES,
  getSyncQueue,
  deleteSyncQueueItem,
  clearSyncQueue as dbClearSyncQueue,
} from './database.js';

export const QUEUE_STATUS = {
  PENDING: 'pending',
  UPLOADING: 'uploading',
  FAILED: 'failed',
};

export const MAX_RETRY_BACKOFF_MS = 300000; // 5 minutes max backoff
export const BASE_RETRY_DELAY_MS = 1000;    // 1 second base delay

/**
 * Calculates exponential backoff delay with jitter.
 * @param {number} retryCount 
 * @returns {number} Delay in milliseconds
 */
export function calculateBackoffDelay(retryCount) {
  const exp = Math.min(retryCount, 8);
  const delay = BASE_RETRY_DELAY_MS * Math.pow(2, exp);
  const jitter = Math.floor(Math.random() * 200); // 0-200ms jitter
  return Math.min(delay + jitter, MAX_RETRY_BACKOFF_MS);
}

/**
 * Enqueues a new sync operation into the local IndexedDB sync_queue.
 * 
 * @param {'entry'|'category'|'vault_meta'} entityType 
 * @param {string} entityId 
 * @param {'create'|'update'|'delete'} operation 
 * @param {object} payload - Encrypted blob & sync metadata (NO plaintext secrets)
 * @param {object} [options={}] - { operationId, status }
 * @returns {Promise<object>} The queued operation record
 */
export async function enqueueSyncOperation(entityType, entityId, operation, payload, options = {}) {
  if (!entityType || !entityId || !operation) {
    throw new Error('entityType, entityId, and operation are required to enqueue a sync operation');
  }

  const operationId = options.operationId || (typeof crypto !== 'undefined' && crypto.randomUUID
    ? crypto.randomUUID()
    : `op-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`);

  // Invariant: DELETE operations in sync_queue must contain ONLY entityId and zero credentials/ciphertext/IV
  let sanitizedPayload = payload || {};
  if (operation === 'delete') {
    sanitizedPayload = {};
  } else if (typeof sanitizedPayload === 'object') {
    const { password, username, notes, title, ...rest } = sanitizedPayload;
    sanitizedPayload = rest;
  }

  const queueRecord = {
    operationId,
    entityType,
    entityId,
    operation,
    payload: sanitizedPayload,
    createdAt: new Date().toISOString(),
    retryCount: 0,
    status: options.status || QUEUE_STATUS.PENDING,
    nextRetryAt: Date.now(),
    lastError: null,
  };

  await runTransaction(STORES.SYNC_QUEUE, 'readwrite', (stores) => {
    stores[STORES.SYNC_QUEUE].put(queueRecord);
  });

  return queueRecord;
}

/**
 * Retrieves pending or ready-to-retry operations in chronological FIFO order.
 * 
 * @param {number} [limit=20] 
 * @param {object} [options={}] - { forceAll: boolean }
 * @returns {Promise<Array<object>>}
 */
export async function peekPendingOperations(limit = 20, options = {}) {
  const allQueue = await getSyncQueue();
  const now = Date.now();
  const forceAll = Boolean(options?.forceAll);

  const eligible = allQueue.filter((item) => {
    if (item.status === QUEUE_STATUS.PENDING) return true;
    if (item.status === QUEUE_STATUS.FAILED) {
      if (forceAll) return true;
      const nextTime = item.nextRetryAt || 0;
      return nextTime <= now;
    }
    // Stalled upload recovery: if connection dropped or app was killed mid-upload > 30s ago
    if (item.status === QUEUE_STATUS.UPLOADING) {
      if (forceAll) return true;
      const uploadStartTime = item.uploadingAt || (item.createdAt ? new Date(item.createdAt).getTime() : 0);
      if (now - uploadStartTime > 30000) {
        return true;
      }
    }
    return false;
  });

  // Sort by createdAt ascending (FIFO)
  eligible.sort((a, b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime());

  return eligible.slice(0, limit);
}

/**
 * Marks an operation as currently uploading to prevent concurrent push attempts.
 * @param {string} operationId 
 * @returns {Promise<void>}
 */
export async function markOperationUploading(operationId) {
  await runTransaction(STORES.SYNC_QUEUE, 'readwrite', (stores) => {
    const req = stores[STORES.SYNC_QUEUE].get(operationId);
    req.onsuccess = () => {
      const item = req.result;
      if (item) {
        item.status = QUEUE_STATUS.UPLOADING;
        item.uploadingAt = Date.now();
        stores[STORES.SYNC_QUEUE].put(item);
      }
    };
  });
}

/**
 * Marks a queued operation as successfully synced by removing it from the queue.
 * @param {string} operationId 
 * @returns {Promise<void>}
 */
export async function markOperationSuccess(operationId) {
  await deleteSyncQueueItem(operationId);
}

/**
 * Marks a queued operation as failed, increments retry count, and calculates backoff.
 * 
 * @param {string} operationId 
 * @param {string|Error} [error] 
 * @returns {Promise<{ retryCount: number, nextRetryAt: number }>}
 */
export async function markOperationFailed(operationId, error = '') {
  const errorMessage = error instanceof Error ? error.message : String(error || 'Sync write failed');

  return runTransaction(STORES.SYNC_QUEUE, 'readwrite', (stores) => {
    return new Promise((resolve, reject) => {
      const req = stores[STORES.SYNC_QUEUE].get(operationId);
      req.onerror = () => reject(req.error);
      req.onsuccess = () => {
        const item = req.result;
        if (!item) {
          return resolve({ retryCount: 0, nextRetryAt: Date.now() });
        }

        const newRetryCount = (item.retryCount || 0) + 1;
        const delay = calculateBackoffDelay(newRetryCount);
        const nextRetryAt = Date.now() + delay;

        item.retryCount = newRetryCount;
        item.status = QUEUE_STATUS.FAILED;
        item.lastError = errorMessage;
        item.nextRetryAt = nextRetryAt;

        stores[STORES.SYNC_QUEUE].put(item);
        resolve({ retryCount: newRetryCount, nextRetryAt });
      };
    });
  });
}

/**
 * Retrieves the total count of pending and failed operations awaiting sync.
 * @returns {Promise<number>}
 */
export async function getPendingQueueCount() {
  const all = await getSyncQueue();
  return all.filter((i) => i.status === QUEUE_STATUS.PENDING || i.status === QUEUE_STATUS.FAILED).length;
}

/**
 * Checks if any pending, uploading, or retry-scheduled operation exists for a given entityId.
 * Used during cloud deletion reconciliation to ensure offline local mutations are never deleted.
 * 
 * @param {string} entityId 
 * @returns {Promise<boolean>}
 */
export async function hasPendingSyncOperation(entityId) {
  if (!entityId) return false;
  const allQueue = await getSyncQueue();
  return allQueue.some((item) => item.entityId === entityId);
}

/**
 * Cancels and purges any pending create or update operations for an entityId.
 * Enforces the invariant: DELETE is terminal for an entry ID, preventing stale updates
 * from resurrecting an entry.
 * 
 * @param {string} entityId 
 * @returns {Promise<number>} Number of cancelled operations
 */
export async function cancelPendingOperationsForEntity(entityId) {
  if (!entityId) return 0;
  const allQueue = await getSyncQueue();
  const toCancel = allQueue.filter((item) => item.entityId === entityId);
  for (const op of toCancel) {
    await deleteSyncQueueItem(op.operationId);
  }
  return toCancel.length;
}

/**
 * Clears all operations in the sync queue.
 * @returns {Promise<void>}
 */
export async function clearSyncQueue() {
  return dbClearSyncQueue();
}
