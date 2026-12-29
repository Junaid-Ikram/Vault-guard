/**
 * VaultGuard — IndexedDB Database Layer with Atomic Transactions (database.js)
 * 
 * Manages persistent storage for vault_meta, encrypted entries, categories,
 * sync_queue, and conflict_archive.
 * All multi-record updates use native IndexedDB transactions for atomicity.
 * 
 * SECURITY RULE: Stored entries contain ONLY encrypted ciphertext and IVs.
 * Titles, passwords, usernames, URLs, and notes are never stored unencrypted.
 * Sync metadata fields contain zero plaintext credentials.
 */

export const DB_NAME = 'vaultguard_db';
export const DB_VERSION = 2;

export const STORES = {
  VAULT_META: 'vault_meta',
  ENTRIES: 'entries',
  CATEGORIES: 'categories',
  SYNC_QUEUE: 'sync_queue',
  CONFLICT_ARCHIVE: 'conflict_archive',
};

export const DEFAULT_CATEGORIES = [
  { id: 'cat-social', name: 'Social', icon: 'globe', color: '#818cf8', order: 0 },
  { id: 'cat-finance', name: 'Finance', icon: 'creditCard', color: '#34d399', order: 1 },
  { id: 'cat-work', name: 'Work', icon: 'fileText', color: '#60a5fa', order: 2 },
  { id: 'cat-shopping', name: 'Shopping', icon: 'shoppingBag', color: '#fb923c', order: 3 },
  { id: 'cat-email', name: 'Email', icon: 'mail', color: '#f472b6', order: 4 },
  { id: 'cat-personal', name: 'Personal', icon: 'user', color: '#94a3b8', order: 5 },
];

let dbInstance = null;

/**
 * Closes the currently cached database instance.
 * Useful for tests and version upgrade transitions.
 */
export function closeDatabase() {
  if (dbInstance) {
    try {
      dbInstance.close();
    } catch (e) {}
    dbInstance = null;
  }
}

/**
 * Opens or upgrades the IndexedDB database.
 * Supports defensive v1 -> v2 schema evolution without destructive data loss.
 * 
 * @returns {Promise<IDBDatabase>}
 */
export function openDatabase() {
  if (dbInstance) {
    return Promise.resolve(dbInstance);
  }

  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = (event) => {
      const db = event.target.result;
      const tx = event.target.transaction;
      const oldVersion = event.oldVersion;

      // ── Version 1: Initial Stores ──
      if (oldVersion < 1) {
        // 1. vault_meta store
        if (!db.objectStoreNames.contains(STORES.VAULT_META)) {
          db.createObjectStore(STORES.VAULT_META, { keyPath: 'id' });
        }

        // 2. entries store with legacy indexes
        if (!db.objectStoreNames.contains(STORES.ENTRIES)) {
          const entryStore = db.createObjectStore(STORES.ENTRIES, { keyPath: 'id' });
          entryStore.createIndex('type', 'type', { unique: false });
          entryStore.createIndex('category', 'category', { unique: false });
          entryStore.createIndex('isFavorite', 'isFavorite', { unique: false });
          entryStore.createIndex('updatedAt', 'updatedAt', { unique: false });
        }

        // 3. categories store
        if (!db.objectStoreNames.contains(STORES.CATEGORIES)) {
          db.createObjectStore(STORES.CATEGORIES, { keyPath: 'id' });
        }
      }

      // ── Version 2: Multi-Device Sync Stores, Indexes & Migration ──
      if (oldVersion < 2) {
        // 1. Create sync_queue store
        if (!db.objectStoreNames.contains(STORES.SYNC_QUEUE)) {
          const queueStore = db.createObjectStore(STORES.SYNC_QUEUE, { keyPath: 'operationId' });
          queueStore.createIndex('idx_entityId', 'entityId', { unique: false });
          queueStore.createIndex('idx_status', 'status', { unique: false });
          queueStore.createIndex('idx_createdAt', 'createdAt', { unique: false });
        }

        // 2. Create conflict_archive store
        if (!db.objectStoreNames.contains(STORES.CONFLICT_ARCHIVE)) {
          const conflictStore = db.createObjectStore(STORES.CONFLICT_ARCHIVE, { keyPath: 'conflictId' });
          conflictStore.createIndex('idx_entityId', 'entityId', { unique: false });
          conflictStore.createIndex('idx_detectedAt', 'detectedAt', { unique: false });
        }

        // 3. Add sync indexes to entries store
        if (db.objectStoreNames.contains(STORES.ENTRIES)) {
          const entryStore = tx.objectStore(STORES.ENTRIES);
          if (!entryStore.indexNames.contains('idx_syncVersion')) {
            entryStore.createIndex('idx_syncVersion', 'syncVersion', { unique: false });
          }
          if (!entryStore.indexNames.contains('idx_isDeleted')) {
            entryStore.createIndex('idx_isDeleted', 'isDeleted', { unique: false });
          }

          // 4. Defensive migration of existing entry records
          const cursorReq = entryStore.openCursor();
          cursorReq.onsuccess = (e) => {
            const cursor = e.target.result;
            if (cursor) {
              const record = cursor.value;

              // Defensive syncVersion: must be number >= 1
              const validSyncVersion = (typeof record.syncVersion === 'number' && record.syncVersion >= 1)
                ? record.syncVersion
                : 1;

              // Defensive deviceId: string | null
              const validDeviceId = (typeof record.deviceId === 'string' && record.deviceId.trim().length > 0)
                ? record.deviceId
                : null;

              // Defensive vekVersion: must be number >= 1
              const validVekVersion = (typeof record.vekVersion === 'number' && record.vekVersion >= 1)
                ? record.vekVersion
                : 1;

              // Defensive isDeleted: boolean
              const validIsDeleted = typeof record.isDeleted === 'boolean'
                ? record.isDeleted
                : false;

              // Defensive deletedAt: string | null. Must be null if isDeleted is false
              let validDeletedAt = null;
              if (validIsDeleted && (typeof record.deletedAt === 'string' || typeof record.deletedAt === 'number')) {
                validDeletedAt = typeof record.deletedAt === 'number'
                  ? new Date(record.deletedAt).toISOString()
                  : record.deletedAt;
              }

              record.syncVersion = validSyncVersion;
              record.deviceId = validDeviceId;
              record.vekVersion = validVekVersion;
              record.isDeleted = validIsDeleted;
              record.deletedAt = validDeletedAt;

              cursor.update(record);
              cursor.continue();
            }
          };
        }

        // 5. Defensive migration of existing vault_meta record
        if (db.objectStoreNames.contains(STORES.VAULT_META)) {
          const metaStore = tx.objectStore(STORES.VAULT_META);
          const metaCursorReq = metaStore.openCursor();
          metaCursorReq.onsuccess = (e) => {
            const cursor = e.target.result;
            if (cursor) {
              const meta = cursor.value;

              // vaultId: If missing or invalid, generate secure UUID
              if (typeof meta.vaultId !== 'string' || meta.vaultId.trim().length === 0) {
                meta.vaultId = typeof crypto !== 'undefined' && crypto.randomUUID
                  ? crypto.randomUUID()
                  : `vault-${Date.now()}`;
              }

              // deviceId: null in Phase 1A (assigned in Phase 1B)
              meta.deviceId = (typeof meta.deviceId === 'string' && meta.deviceId.trim().length > 0)
                ? meta.deviceId
                : null;

              // vekVersion: must be number >= 1
              if (typeof meta.vekVersion !== 'number' || meta.vekVersion < 1) {
                meta.vekVersion = 1;
              }

              // cloudLinked: boolean, default false
              meta.cloudLinked = typeof meta.cloudLinked === 'boolean'
                ? meta.cloudLinked
                : false;

              // passwordChangeVersion: must be number >= 1
              if (typeof meta.passwordChangeVersion !== 'number' || meta.passwordChangeVersion < 1) {
                meta.passwordChangeVersion = 1;
              }

              // CRITICAL: Existing cryptographic fields (salt, encryptedVEK, recoverySalt,
              // encryptedVEK_recovery) are preserved exactly as-is. NEVER regenerated.

              cursor.update(meta);
              cursor.continue();
            }
          };
        }
      }
    };

    request.onsuccess = (event) => {
      dbInstance = event.target.result;
      resolve(dbInstance);
    };

    request.onerror = (event) => {
      reject(new Error(`Failed to open IndexedDB: ${event.target.error}`));
    };
  });
}

/**
 * Executes a function within an atomic IndexedDB transaction.
 * Automatically handles commit and rollback on error.
 * 
 * @param {string|string[]} storeNames - Name or array of store names
 * @param {'readonly'|'readwrite'} mode - Transaction mode
 * @param {(stores: Object.<string, IDBObjectStore>, transaction: IDBTransaction) => Promise<any>} transactionFn 
 * @returns {Promise<any>}
 */
export async function runTransaction(storeNames, mode, transactionFn) {
  const db = await openDatabase();
  const names = Array.isArray(storeNames) ? storeNames : [storeNames];

  return new Promise((resolve, reject) => {
    const tx = db.transaction(names, mode);
    const storeMap = {};

    for (const name of names) {
      storeMap[name] = tx.objectStore(name);
    }

    let result;
    let executionPromise;

    try {
      executionPromise = transactionFn(storeMap, tx);
    } catch (err) {
      tx.abort();
      return reject(err);
    }

    if (executionPromise && typeof executionPromise.then === 'function') {
      executionPromise
        .then((res) => {
          result = res;
        })
        .catch((err) => {
          tx.abort();
          reject(err);
        });
    }

    tx.oncomplete = () => {
      resolve(result);
    };

    tx.onerror = (event) => {
      reject(new Error(`Transaction failed: ${event.target.error}`));
    };

    tx.onabort = () => {
      reject(new Error('Transaction was aborted'));
    };
  });
}

// ── Vault Meta CRUD ──

/**
 * Retrieves the vault metadata record.
 * @returns {Promise<object|null>}
 */
export async function getVaultMeta() {
  return runTransaction(STORES.VAULT_META, 'readonly', (stores) => {
    return new Promise((resolve, reject) => {
      const req = stores[STORES.VAULT_META].get('master');
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  });
}

/**
 * Saves or updates the vault metadata record.
 * @param {object} meta 
 * @returns {Promise<void>}
 */
export async function setVaultMeta(meta) {
  const record = { ...meta, id: 'master' };
  return runTransaction(STORES.VAULT_META, 'readwrite', (stores) => {
    stores[STORES.VAULT_META].put(record);
  });
}

// ── Entries CRUD ──

/**
 * Retrieves all encrypted entries.
 * By default filters out soft-deleted tombstones (isDeleted === true).
 * Pass includeDeleted = true when managing sync queues or tombstone replication.
 * 
 * @param {boolean} [includeDeleted=false]
 * @returns {Promise<Array<object>>}
 */
export async function getAllEntries(includeDeleted = false) {
  return runTransaction(STORES.ENTRIES, 'readonly', (stores) => {
    return new Promise((resolve, reject) => {
      const req = stores[STORES.ENTRIES].getAll();
      req.onsuccess = () => {
        const records = req.result || [];
        if (includeDeleted) {
          resolve(records);
        } else {
          resolve(records.filter((r) => r.isDeleted !== true));
        }
      };
      req.onerror = () => reject(req.error);
    });
  });
}

/**
 * Retrieves a single encrypted entry by ID.
 * @param {string} id 
 * @returns {Promise<object|null>}
 */
export async function getEntryById(id) {
  return runTransaction(STORES.ENTRIES, 'readonly', (stores) => {
    return new Promise((resolve, reject) => {
      const req = stores[STORES.ENTRIES].get(id);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  });
}

/**
 * Saves or updates an encrypted entry with default sync fields.
 * Backward compatible with existing callers.
 * 
 * @param {object} entry - Must contain { id, iv, ciphertext }
 * @returns {Promise<void>}
 */
export async function saveEntry(entry) {
  if (!entry || !entry.id || !entry.iv || !entry.ciphertext) {
    throw new Error('Invalid entry record: id, iv, and ciphertext are required');
  }

  const isDeleted = typeof entry.isDeleted === 'boolean' ? entry.isDeleted : false;
  const deletedAt = isDeleted ? (entry.deletedAt || new Date().toISOString()) : null;

  const record = {
    id: entry.id,
    type: entry.type || 'login',
    iv: entry.iv,
    ciphertext: entry.ciphertext,
    category: entry.category || 'cat-personal',
    androidPackage: entry.androidPackage || '',
    isFavorite: Boolean(entry.isFavorite),
    createdAt: entry.createdAt || Date.now(),
    updatedAt: Date.now(),
    syncVersion: typeof entry.syncVersion === 'number' && entry.syncVersion >= 1 ? entry.syncVersion : 1,
    deviceId: (typeof entry.deviceId === 'string' && entry.deviceId.trim().length > 0) ? entry.deviceId : null,
    vekVersion: typeof entry.vekVersion === 'number' && entry.vekVersion >= 1 ? entry.vekVersion : 1,
    isDeleted: isDeleted,
    deletedAt: deletedAt,
  };

  return runTransaction(STORES.ENTRIES, 'readwrite', (stores) => {
    stores[STORES.ENTRIES].put(record);
  });
}

/**
 * Saves or updates an encrypted entry and records a synchronization operation
 * within a single atomic IndexedDB transaction.
 * 
 * ATOMIC GUARANTEE:
 * - If the entry write fails, no sync_queue operation is committed.
 * - If the queue write fails, no entry change is committed.
 * - Increments syncVersion on update (syncVersion = old + 1).
 * - Generates a stable, unique operationId for retry idempotency.
 * 
 * @param {object} entry - Must contain { id, iv, ciphertext }
 * @param {object} [options={}] - Optional overrides { operation, operationId, syncVersion, deviceId }
 * @returns {Promise<{ entry: object, queue: object }>}
 */
export async function saveEntryAtomic(entry, options = {}) {
  if (!entry || !entry.id || !entry.iv || !entry.ciphertext) {
    throw new Error('Invalid entry record: id, iv, and ciphertext are required');
  }

  const db = await openDatabase();

  return new Promise((resolve, reject) => {
    const tx = db.transaction([STORES.ENTRIES, STORES.SYNC_QUEUE], 'readwrite');
    const entryStore = tx.objectStore(STORES.ENTRIES);
    const queueStore = tx.objectStore(STORES.SYNC_QUEUE);

    let savedRecord = null;
    let queueRecord = null;

    tx.onerror = () => {
      reject(new Error(`saveEntryAtomic transaction failed: ${tx.error ? (tx.error.message || tx.error) : 'Unknown error'}`));
    };

    tx.onabort = () => {
      reject(new Error('saveEntryAtomic transaction was aborted'));
    };

    tx.oncomplete = () => {
      resolve({ entry: savedRecord, queue: queueRecord });
    };

    // 1. Check existing record to determine create vs update and calculate syncVersion
    const getReq = entryStore.get(entry.id);

    getReq.onerror = () => {
      tx.abort();
      reject(getReq.error);
    };

    getReq.onsuccess = () => {
      const existing = getReq.result;
      const isUpdate = existing !== undefined && existing !== null;
      const operation = options.operation || (isUpdate ? 'update' : 'create');

      let syncVersion = 1;
      if (typeof options.syncVersion === 'number' && options.syncVersion >= 1) {
        syncVersion = options.syncVersion;
      } else if (isUpdate) {
        const oldVersion = (typeof existing.syncVersion === 'number' && existing.syncVersion >= 1)
          ? existing.syncVersion
          : 1;
        syncVersion = oldVersion + 1;
      } else if (typeof entry.syncVersion === 'number' && entry.syncVersion >= 1) {
        syncVersion = entry.syncVersion;
      }

      const isDeleted = typeof entry.isDeleted === 'boolean'
        ? entry.isDeleted
        : (isUpdate ? Boolean(existing.isDeleted) : false);

      const deletedAt = isDeleted
        ? (entry.deletedAt || (isUpdate && existing.deletedAt) || new Date().toISOString())
        : null;

      savedRecord = {
        id: entry.id,
        type: entry.type || (isUpdate ? existing.type : 'login'),
        iv: entry.iv,
        ciphertext: entry.ciphertext,
        category: entry.category || (isUpdate ? existing.category : 'cat-personal'),
        androidPackage: entry.androidPackage !== undefined
          ? entry.androidPackage
          : (isUpdate ? (existing.androidPackage || '') : ''),
        isFavorite: entry.isFavorite !== undefined
          ? Boolean(entry.isFavorite)
          : (isUpdate ? Boolean(existing.isFavorite) : false),
        createdAt: entry.createdAt || (isUpdate ? existing.createdAt : Date.now()),
        updatedAt: Date.now(),
        syncVersion: syncVersion,
        deviceId: options.deviceId || entry.deviceId || (isUpdate ? existing.deviceId : null),
        vekVersion: typeof entry.vekVersion === 'number' && entry.vekVersion >= 1
          ? entry.vekVersion
          : (isUpdate && existing.vekVersion ? existing.vekVersion : 1),
        isDeleted: isDeleted,
        deletedAt: deletedAt,
      };

      const operationId = options.operationId || (typeof crypto !== 'undefined' && crypto.randomUUID
        ? crypto.randomUUID()
        : `op-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`);

      // Queue payload contains encrypted blob & sync metadata.
      // ZERO plaintext passwords, usernames, URLs, or notes!
      const queuePayload = {
        id: savedRecord.id,
        type: savedRecord.type,
        category: savedRecord.category,
        androidPackage: savedRecord.androidPackage,
        isFavorite: savedRecord.isFavorite,
        iv: savedRecord.iv,
        ciphertext: savedRecord.ciphertext,
        syncVersion: savedRecord.syncVersion,
        deviceId: savedRecord.deviceId,
        vekVersion: savedRecord.vekVersion,
        isDeleted: savedRecord.isDeleted,
        deletedAt: savedRecord.deletedAt,
        createdAt: savedRecord.createdAt,
        updatedAt: savedRecord.updatedAt,
      };

      queueRecord = {
        operationId: operationId,
        entityType: 'entry',
        entityId: savedRecord.id,
        operation: operation,
        payload: queuePayload,
        createdAt: new Date().toISOString(),
        retryCount: 0,
        status: 'pending',
      };

      try {
        entryStore.put(savedRecord);
        queueStore.put(queueRecord);
      } catch (err) {
        tx.abort();
        reject(err);
      }
    };
  });
}

/**
 * Deletes an entry by ID from the entries store.
 * @param {string} id 
 * @returns {Promise<void>}
 */
export async function deleteEntry(id) {
  return runTransaction(STORES.ENTRIES, 'readwrite', (stores) => {
    stores[STORES.ENTRIES].delete(id);
  });
}

// ── Categories CRUD ──

/**
 * Retrieves all categories. If none exist, initializes default categories.
 * @returns {Promise<Array<object>>}
 */
export async function getAllCategories() {
  const categories = await runTransaction(STORES.CATEGORIES, 'readonly', (stores) => {
    return new Promise((resolve, reject) => {
      const req = stores[STORES.CATEGORIES].getAll();
      req.onsuccess = () => resolve(req.result || []);
      req.onerror = () => reject(req.error);
    });
  });

  if (categories.length === 0) {
    await initDefaultCategories();
    return DEFAULT_CATEGORIES;
  }

  return categories.sort((a, b) => (a.order ?? 0) - (b.order ?? 0));
}

/**
 * Initializes default category records.
 * @returns {Promise<void>}
 */
export async function initDefaultCategories() {
  return runTransaction(STORES.CATEGORIES, 'readwrite', (stores) => {
    for (const cat of DEFAULT_CATEGORIES) {
      stores[STORES.CATEGORIES].put(cat);
    }
  });
}

/**
 * Saves or updates a category.
 * @param {object} category 
 * @returns {Promise<void>}
 */
export async function saveCategory(category) {
  return runTransaction(STORES.CATEGORIES, 'readwrite', (stores) => {
    stores[STORES.CATEGORIES].put(category);
  });
}

/**
 * Deletes a category.
 * @param {string} id 
 * @returns {Promise<void>}
 */
export async function deleteCategory(id) {
  return runTransaction(STORES.CATEGORIES, 'readwrite', (stores) => {
    stores[STORES.CATEGORIES].delete(id);
  });
}

// ── Sync Queue Helpers (Phase 1A Foundation) ──

/**
 * Retrieves all queued synchronization operations.
 * @param {string} [status] - Optional filter by status ('pending', etc.)
 * @returns {Promise<Array<object>>}
 */
export async function getSyncQueue(status = null) {
  return runTransaction(STORES.SYNC_QUEUE, 'readonly', (stores) => {
    return new Promise((resolve, reject) => {
      if (status) {
        const index = stores[STORES.SYNC_QUEUE].index('idx_status');
        const req = index.getAll(status);
        req.onsuccess = () => resolve(req.result || []);
        req.onerror = () => reject(req.error);
      } else {
        const req = stores[STORES.SYNC_QUEUE].getAll();
        req.onsuccess = () => resolve(req.result || []);
        req.onerror = () => reject(req.error);
      }
    });
  });
}

/**
 * Retrieves a single sync_queue item by operationId.
 * @param {string} operationId 
 * @returns {Promise<object|null>}
 */
export async function getSyncQueueItem(operationId) {
  return runTransaction(STORES.SYNC_QUEUE, 'readonly', (stores) => {
    return new Promise((resolve, reject) => {
      const req = stores[STORES.SYNC_QUEUE].get(operationId);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  });
}

/**
 * Deletes a processed sync_queue item.
 * @param {string} operationId 
 * @returns {Promise<void>}
 */
export async function deleteSyncQueueItem(operationId) {
  return runTransaction(STORES.SYNC_QUEUE, 'readwrite', (stores) => {
    stores[STORES.SYNC_QUEUE].delete(operationId);
  });
}

/**
 * Clears all operations from the sync_queue.
 * @returns {Promise<void>}
 */
export async function clearSyncQueue() {
  return runTransaction(STORES.SYNC_QUEUE, 'readwrite', (stores) => {
    stores[STORES.SYNC_QUEUE].clear();
  });
}

// ── Conflict Archive Helpers (Phase 1A Foundation) ──

/**
 * Retrieves all records from conflict_archive.
 * @returns {Promise<Array<object>>}
 */
export async function getConflictArchive() {
  return runTransaction(STORES.CONFLICT_ARCHIVE, 'readonly', (stores) => {
    return new Promise((resolve, reject) => {
      const req = stores[STORES.CONFLICT_ARCHIVE].getAll();
      req.onsuccess = () => resolve(req.result || []);
      req.onerror = () => reject(req.error);
    });
  });
}

/**
 * Saves a conflict record into conflict_archive.
 * @param {object} conflictRecord 
 * @returns {Promise<void>}
 */
export async function saveConflictRecord(conflictRecord) {
  if (!conflictRecord || !conflictRecord.conflictId) {
    throw new Error('Invalid conflict record: conflictId is required');
  }
  return runTransaction(STORES.CONFLICT_ARCHIVE, 'readwrite', (stores) => {
    stores[STORES.CONFLICT_ARCHIVE].put(conflictRecord);
  });
}

// ── Vault Wipe & Atomic Bulk Operations ──

/**
 * Wipes all application records from IndexedDB across all stores.
 * SECURITY NOTE: This removes all database records; it is not physical hardware-level erasure.
 * @returns {Promise<void>}
 */
export async function wipeAllVaultData() {
  const storeNames = [
    STORES.VAULT_META,
    STORES.ENTRIES,
    STORES.CATEGORIES,
    STORES.SYNC_QUEUE,
    STORES.CONFLICT_ARCHIVE,
  ];

  return runTransaction(storeNames, 'readwrite', (stores) => {
    for (const name of storeNames) {
      if (stores[name]) {
        stores[name].clear();
      }
    }
  });
}

/**
 * Deletes all stored entries from the database while keeping vault metadata and categories.
 * @returns {Promise<void>}
 */
export async function clearAllEntries() {
  return runTransaction(STORES.ENTRIES, 'readwrite', (stores) => {
    stores[STORES.ENTRIES].clear();
  });
}
