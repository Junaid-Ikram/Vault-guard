/**
 * VaultGuard — In-Memory Search Index (search.js)
 * 
 * SECURITY ARCHITECTURE:
 * 1. Entry titles, usernames, and URLs are stored encrypted in IndexedDB.
 * 2. On vault unlock, only the minimum searchable fields are decrypted and stored in an in-memory index.
 * 3. Full sensitive fields (passwords, card details, secure notes) remain encrypted until entry is opened.
 * 4. On lock, the search index is completely destroyed and set to null.
 */

import { decryptEntry } from '../crypto/encryption.js';
import { getAllEntries, saveEntryAtomic } from '../db/database.js';

let searchIndex = null; // Map<entryId, SearchableItem>

/**
 * @typedef {object} SearchableItem
 * @property {string} id
 * @property {string} type - 'login' | 'card' | 'note' | 'identity'
 * @property {string} title
 * @property {string} subtitle - username / card masked / email
 * @property {string} url
 * @property {string} category
 * @property {boolean} isFavorite
 * @property {number} updatedAt
 * @property {number} createdAt
 */

/**
 * Builds or rebuilds the in-memory search index from stored encrypted entry records.
 * Decrypts only the minimum fields necessary for search and list display.
 * 
 * @param {Array<object>} encryptedEntries - Array of stored DB entry records
 * @param {CryptoKey} vek - In-memory Vault Encryption Key
 * @returns {Promise<void>}
 */
export async function buildSearchIndex(encryptedEntries, vek) {
  searchIndex = new Map();

  if (!encryptedEntries || encryptedEntries.length === 0 || !vek) {
    return;
  }

  for (const record of encryptedEntries) {
    // CRITICAL: Never index or display soft-deleted entries/tombstones!
    if (record.isDeleted === true) {
      continue;
    }

    try {
      let decrypted = null;
      let effectiveType = record.type;
      try {
        decrypted = await decryptEntry(record.ciphertext, record.iv, vek, record.id, record.type);
      } catch (err) {
        // Fallback: If type was mismatched or defaulted, probe without type
        decrypted = await decryptEntry(record.ciphertext, record.iv, vek, record.id, null);
        if (decrypted && decrypted.type) {
          effectiveType = decrypted.type;
          record.type = effectiveType;
          saveEntryAtomic(record, { operation: 'update' }).catch(() => {});
        }
      }
      
      let subtitle = '';

      if (effectiveType === 'login') {
        subtitle = decrypted.username || '';
      } else if (effectiveType === 'card') {
        const last4 = (decrypted.cardNumber || '').slice(-4);
        subtitle = last4 ? `•••• •••• •••• ${last4}` : (decrypted.cardholderName || '');
      } else if (effectiveType === 'identity') {
        subtitle = decrypted.email || `${decrypted.firstName || ''} ${decrypted.lastName || ''}`.trim();
      } else if (effectiveType === 'note') {
        subtitle = (decrypted.content || '').slice(0, 40);
      }

      searchIndex.set(record.id, {
        id: record.id,
        type: record.type,
        title: decrypted.title || 'Untitled',
        subtitle: subtitle,
        url: decrypted.url || '',
        androidPackage: decrypted.androidPackage || record.androidPackage || '',
        category: record.category || 'cat-personal',
        isFavorite: Boolean(record.isFavorite),
        updatedAt: record.updatedAt || record.createdAt || Date.now(),
        createdAt: record.createdAt || Date.now(),
      });
    } catch (err) {
      // If a single entry fails decryption (corrupted), add an indicator item
      searchIndex.set(record.id, {
        id: record.id,
        type: record.type,
        title: 'Corrupted Entry',
        subtitle: 'Decryption failed',
        url: '',
        category: record.category,
        isFavorite: false,
        isCorrupted: true,
        updatedAt: record.updatedAt,
        createdAt: record.createdAt,
      });
    }
  }
}

/**
 * Adds or updates a single entry in the active search index.
 * 
 * @param {string} id 
 * @param {string} type 
 * @param {string} category 
 * @param {boolean} isFavorite 
 * @param {object} decryptedPayload 
 */
export function updateIndexEntry(id, type, category, isFavorite, decryptedPayload) {
  if (!searchIndex) return;

  let subtitle = '';

  if (type === 'login') {
    subtitle = decryptedPayload.username || '';
  } else if (type === 'card') {
    const last4 = (decryptedPayload.cardNumber || '').slice(-4);
    subtitle = last4 ? `•••• •••• •••• ${last4}` : (decryptedPayload.cardholderName || '');
  } else if (type === 'identity') {
    subtitle = decryptedPayload.email || `${decryptedPayload.firstName || ''} ${decryptedPayload.lastName || ''}`.trim();
  } else if (type === 'note') {
    subtitle = (decryptedPayload.content || '').slice(0, 40);
  }

  searchIndex.set(id, {
    id,
    type,
    title: decryptedPayload.title || 'Untitled',
    subtitle,
    url: decryptedPayload.url || '',
    androidPackage: decryptedPayload.androidPackage || '',
    category,
    isFavorite: Boolean(isFavorite),
    updatedAt: Date.now(),
    createdAt: searchIndex.get(id)?.createdAt || Date.now(),
  });
}

/**
 * Removes an entry from the in-memory search index.
 * @param {string} id 
 */
export function removeIndexEntry(id) {
  if (searchIndex) {
    searchIndex.delete(id);
  }
}

/**
 * Searches the in-memory index with optional filtering by query, category, type, and favorites.
 * 
 * @param {object} [filters]
 * @param {string} [filters.query='']
 * @param {string} [filters.category]
 * @param {string} [filters.type]
 * @param {boolean} [filters.favoritesOnly=false]
 * @returns {Array<SearchableItem>}
 */
export function queryIndex(filters = {}) {
  if (!searchIndex) return [];

  const { query = '', category = null, type = null, favoritesOnly = false } = filters;
  const cleanQuery = query.trim().toLowerCase();

  const results = [];

  for (const item of searchIndex.values()) {
    if (favoritesOnly && !item.isFavorite) continue;
    if (category && category !== 'all' && item.category !== category) continue;
    if (type && type !== 'all' && item.type !== type) continue;

    if (cleanQuery) {
      const matchTitle = item.title.toLowerCase().includes(cleanQuery);
      const matchSubtitle = item.subtitle.toLowerCase().includes(cleanQuery);
      const matchUrl = item.url.toLowerCase().includes(cleanQuery);
      if (!matchTitle && !matchSubtitle && !matchUrl) continue;
    }

    results.push(item);
  }

  // Sort favorites first, then by updatedAt descending
  return results.sort((a, b) => {
    if (a.isFavorite && !b.isFavorite) return -1;
    if (!a.isFavorite && b.isFavorite) return 1;
    return b.updatedAt - a.updatedAt;
  });
}

/**
 * Returns summary statistics from the in-memory index for the dashboard.
 * @returns {{ totalCount: number, favoriteCount: number, typeCounts: object }}
 */
export function getIndexStats() {
  if (!searchIndex) {
    return { totalCount: 0, favoriteCount: 0, typeCounts: {} };
  }

  let totalCount = 0;
  let favoriteCount = 0;
  const typeCounts = { login: 0, card: 0, note: 0, identity: 0 };

  for (const item of searchIndex.values()) {
    totalCount++;
    if (item.isFavorite) favoriteCount++;
    if (typeCounts[item.type] !== undefined) {
      typeCounts[item.type]++;
    }
  }

  return { totalCount, favoriteCount, typeCounts };
}

/**
 * Completely destroys the in-memory search index on vault lock.
 */
export function destroySearchIndex() {
  if (searchIndex) {
    searchIndex.clear();
    searchIndex = null;
  }
}

/**
 * Rebuilds the search index from all stored entries in the database.
 * @param {CryptoKey} vek 
 */
export async function rebuildIndex(vek) {
  const all = await getAllEntries();
  await buildSearchIndex(all, vek);
}

