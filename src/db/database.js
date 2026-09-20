/**
 * VaultGuard — IndexedDB Database Layer with Atomic Transactions (database.js)
 * 
 * Manages persistent storage for vault_meta, encrypted entries, and categories.
 * All multi-record updates use native IndexedDB transactions for atomicity.
 * 
 * SECURITY RULE: Stored entries contain ONLY encrypted ciphertext and IVs.
 * Titles, passwords, usernames, URLs, and notes are never stored unencrypted.
 */

export const DB_NAME = 'vaultguard_db';
export const DB_VERSION = 1;

export const STORES = {
  VAULT_META: 'vault_meta',
  ENTRIES: 'entries',
  CATEGORIES: 'categories',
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
 * Opens or upgrades the IndexedDB database.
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

      // 1. vault_meta store
      if (!db.objectStoreNames.contains(STORES.VAULT_META)) {
        db.createObjectStore(STORES.VAULT_META, { keyPath: 'id' });
      }

      // 2. entries store with indexes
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
 * @returns {Promise<Array<object>>}
 */
export async function getAllEntries() {
  return runTransaction(STORES.ENTRIES, 'readonly', (stores) => {
    return new Promise((resolve, reject) => {
      const req = stores[STORES.ENTRIES].getAll();
      req.onsuccess = () => resolve(req.result || []);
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
 * Saves or updates an encrypted entry.
 * @param {object} entry - Must contain { id, type, iv, ciphertext, category, isFavorite, createdAt, updatedAt }
 * @returns {Promise<void>}
 */
export async function saveEntry(entry) {
  if (!entry || !entry.id || !entry.iv || !entry.ciphertext) {
    throw new Error('Invalid entry record: id, iv, and ciphertext are required');
  }

  const record = {
    id: entry.id,
    type: entry.type || 'login',
    iv: entry.iv,
    ciphertext: entry.ciphertext,
    category: entry.category || 'cat-personal',
    isFavorite: Boolean(entry.isFavorite),
    createdAt: entry.createdAt || Date.now(),
    updatedAt: Date.now(),
  };

  return runTransaction(STORES.ENTRIES, 'readwrite', (stores) => {
    stores[STORES.ENTRIES].put(record);
  });
}

/**
 * Deletes an entry by ID.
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

// ── Vault Wipe & Atomic Bulk Operations ──

/**
 * Wipes all application records from IndexedDB.
 * SECURITY NOTE: This removes all database records; it is not physical hardware-level erasure.
 * @returns {Promise<void>}
 */
export async function wipeAllVaultData() {
  return runTransaction([STORES.VAULT_META, STORES.ENTRIES, STORES.CATEGORIES], 'readwrite', (stores) => {
    stores[STORES.VAULT_META].clear();
    stores[STORES.ENTRIES].clear();
    stores[STORES.CATEGORIES].clear();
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

