/**
 * VaultGuard — AEAD-Authenticated Encrypted Backup Service (backup.js)
 * 
 * Implements versioned, AEAD-authenticated backups using AES-256-GCM.
 * The unencrypted backup header is authenticated as GCM AAD to detect tampering.
 * 
 * Android / Native Support:
 * - Uses @capacitor/filesystem to write backups to device storage.
 * - Uses @capacitor/share to trigger the native Android Share Sheet.
 * - Fallback to standard web Blob/anchor download in browser environments.
 * 
 * SECURITY ATOMICITY RULE:
 * Existing vault data remains 100% untouched until all backup validation,
 * decryption, schema checking, and conflict resolution have completed successfully.
 * 
 * DATA EXPOSURE AUDIT:
 * Zero plaintext credentials, notes, passwords, or personal details exist in the
 * backup file. All payload data is AEAD-encrypted using AES-256-GCM with PBKDF2 (600,000 iterations).
 */

import { Capacitor } from '@capacitor/core';
import { Filesystem, Directory, Encoding } from '@capacitor/filesystem';
import { Share } from '@capacitor/share';
import { generateSalt, deriveBackupKey, PBKDF2_ITERATIONS } from '../crypto/kdf.js';
import {
  encryptBackupPayload,
  decryptBackupPayload,
  encryptEntry,
  decryptEntry,
} from '../crypto/encryption.js';
import {
  arrayBufferToBase64,
  base64ToArrayBuffer,
  base64ToUint8Array,
} from '../crypto/encoding.js';
import {
  getVaultMeta,
  getAllEntries,
  getAllCategories,
  runTransaction,
  STORES,
} from '../db/database.js';
import { getActiveVEK } from './vault.js';
import { buildSearchIndex } from './search.js';
import { syncAllVaultCredentialsToNative } from './autofill.js';

export const BACKUP_FORMAT = 'vaultguard-backup';
export const CURRENT_FORMAT_VERSION = 1;
export const APP_VERSION = '1.3.0';

/**
 * Safely converts any buffer type (ArrayBuffer, Uint8Array, number array, or string) to Base64.
 * @param {ArrayBuffer|Uint8Array|Array<number>|object|string} buf 
 * @returns {string|null}
 */
export function safeBufferToBase64(buf) {
  if (!buf) return null;
  if (typeof buf === 'string') return buf;
  if (buf instanceof Uint8Array) {
    return arrayBufferToBase64(buf);
  }
  if (buf instanceof ArrayBuffer) {
    return arrayBufferToBase64(buf);
  }
  if (Array.isArray(buf) || (typeof buf === 'object' && typeof buf.length === 'number')) {
    return arrayBufferToBase64(new Uint8Array(buf));
  }
  if (typeof buf === 'object') {
    const values = Object.values(buf);
    if (values.length > 0 && typeof values[0] === 'number') {
      return arrayBufferToBase64(new Uint8Array(values));
    }
  }
  return null;
}

/**
 * Safely converts Base64 or buffer to Uint8Array.
 * @param {string|Uint8Array|ArrayBuffer} val 
 * @returns {Uint8Array|null}
 */
export function safeBase64ToUint8Array(val) {
  if (!val) return null;
  if (val instanceof Uint8Array) return val;
  if (val instanceof ArrayBuffer) return new Uint8Array(val);
  if (typeof val === 'string') return base64ToUint8Array(val);
  return null;
}

/**
 * Safely converts Base64 or buffer to ArrayBuffer.
 * @param {string|ArrayBuffer|Uint8Array} val 
 * @returns {ArrayBuffer|null}
 */
export function safeBase64ToArrayBuffer(val) {
  if (!val) return null;
  if (val instanceof ArrayBuffer) return val;
  if (val instanceof Uint8Array) {
    return val.buffer.slice(val.byteOffset, val.byteOffset + val.byteLength);
  }
  if (typeof val === 'string') return base64ToArrayBuffer(val);
  return null;
}

/**
 * Exports the entire vault into an AEAD-authenticated encrypted backup string.
 * All credentials are protected under AES-256-GCM with a 256-bit PBKDF2 derived key.
 * 
 * @param {string} backupPassword 
 * @returns {Promise<string>} Serialized JSON backup file content
 */
export async function exportVaultBackup(backupPassword) {
  if (!backupPassword || typeof backupPassword !== 'string' || backupPassword.length < 8) {
    throw new Error('Backup password must be at least 8 characters');
  }

  // 1. Gather all vault data
  const meta = await getVaultMeta();
  if (!meta) throw new Error('No vault found to backup');

  const entries = await getAllEntries();
  const categories = await getAllCategories();
  const activeVek = getActiveVEK();

  // 2. Prepare entries: if vault is unlocked, decrypt entries so they can be re-encrypted
  // into any vault upon restore, while keeping legacy iv/ciphertext.
  const exportedEntries = [];
  for (const e of entries) {
    let entryData = null;
    if (activeVek && e.ciphertext && e.iv) {
      try {
        entryData = await decryptEntry(e.ciphertext, e.iv, activeVek, e.id, e.type);
      } catch (err) {
        // Leave entryData as null if decryption fails
      }
    }

    exportedEntries.push({
      id: e.id,
      type: e.type,
      category: e.category || 'cat-personal',
      androidPackage: e.androidPackage || '',
      isFavorite: Boolean(e.isFavorite),
      createdAt: e.createdAt || Date.now(),
      updatedAt: e.updatedAt || Date.now(),
      data: entryData,
      iv: safeBufferToBase64(e.iv),
      ciphertext: safeBufferToBase64(e.ciphertext),
    });
  }

  // 3. Format internal payload (stored inside encrypted blob)
  const payload = {
    vault: {
      salt: safeBufferToBase64(meta.salt),
      encryptedVEK: safeBufferToBase64(meta.encryptedVEK),
      recoverySalt: safeBufferToBase64(meta.recoverySalt),
      encryptedVEK_recovery: safeBufferToBase64(meta.encryptedVEK_recovery),
      vaultFormatVersion: meta.vaultFormatVersion || 1,
      cryptoVersion: meta.cryptoVersion || 1,
      settings: meta.settings || {},
      createdAt: meta.createdAt || Date.now(),
    },
    entries: exportedEntries,
    categories: categories.map((c) => ({
      id: c.id,
      name: c.name,
      icon: c.icon,
      color: c.color,
      order: c.order,
    })),
  };

  // 4. Derive backup key with PBKDF2 (600,000 rounds)
  const salt = generateSalt(16);
  const backupKey = await deriveBackupKey(backupPassword, salt);

  // 5. Create unencrypted header (authenticated via AAD)
  const header = {
    format: BACKUP_FORMAT,
    formatVersion: CURRENT_FORMAT_VERSION,
    appVersion: APP_VERSION,
    createdAt: new Date().toISOString(),
    entryCount: entries.length,
  };

  // 6. Encrypt payload with header as AAD
  const { iv, ciphertext } = await encryptBackupPayload(payload, backupKey, header);

  // 7. Assemble complete backup file
  const backupFileObject = {
    format: header.format,
    formatVersion: header.formatVersion,
    appVersion: header.appVersion,
    createdAt: header.createdAt,
    entryCount: header.entryCount,
    kdf: {
      algorithm: 'PBKDF2',
      hash: 'SHA-256',
      iterations: PBKDF2_ITERATIONS,
    },
    salt: arrayBufferToBase64(salt),
    iv: arrayBufferToBase64(iv),
    ciphertext: arrayBufferToBase64(ciphertext),
  };

  return JSON.stringify(backupFileObject, null, 2);
}

/**
 * Validates and imports a backup file.
 * 
 * @param {string} backupJsonString 
 * @param {string} backupPassword 
 * @param {'skip'|'overwrite'|'keep_both'} [conflictStrategy='keep_both']
 * @returns {Promise<{ importedCount: number, skippedCount: number, rejectedEntries: Array<string>, warning: string|null }>}
 */
export async function importVaultBackup(backupJsonString, backupPassword, conflictStrategy = 'keep_both') {
  // 1. Structural JSON validation
  let backup;
  try {
    backup = JSON.parse(backupJsonString);
  } catch (e) {
    throw new Error('Invalid backup file: Malformed JSON');
  }

  if (backup.format !== BACKUP_FORMAT) {
    throw new Error(`Invalid backup file: Format must be "${BACKUP_FORMAT}"`);
  }

  if (typeof backup.formatVersion !== 'number' || backup.formatVersion > CURRENT_FORMAT_VERSION) {
    throw new Error(`Unsupported backup format version ${backup.formatVersion}. Please update VaultGuard.`);
  }

  if (!backup.salt || !backup.iv || !backup.ciphertext) {
    throw new Error('Invalid backup file: Missing cryptographic headers');
  }

  // 2. Derive backup key and decrypt payload
  const salt = safeBase64ToUint8Array(backup.salt);
  const iv = safeBase64ToUint8Array(backup.iv);
  const ciphertext = safeBase64ToArrayBuffer(backup.ciphertext);

  const iterations = backup.kdf?.iterations || PBKDF2_ITERATIONS;
  const backupKey = await deriveBackupKey(backupPassword, salt, iterations);

  const header = {
    format: backup.format,
    formatVersion: backup.formatVersion,
    appVersion: backup.appVersion || '',
    createdAt: backup.createdAt || '',
    entryCount: backup.entryCount || 0,
  };

  let decryptedPayload;
  try {
    decryptedPayload = await decryptBackupPayload(ciphertext, iv, backupKey, header);
  } catch (err) {
    throw new Error('Incorrect backup password or corrupted/tampered backup file');
  }

  // 3. Validate decrypted payload structure
  if (!decryptedPayload || !Array.isArray(decryptedPayload.entries)) {
    throw new Error('Invalid backup content: Missing entries array');
  }

  let warning = null;
  if (backup.entryCount !== decryptedPayload.entries.length) {
    warning = `Backup entry count mismatch: Header declared ${backup.entryCount}, but payload contains ${decryptedPayload.entries.length}`;
  }

  // 4. Validate entries & prepare for import
  const existingMeta = await getVaultMeta();
  const existingEntries = await getAllEntries();
  const existingIdMap = new Map(existingEntries.map((e) => [e.id, e]));
  const activeVek = getActiveVEK();

  const entriesToInsert = [];
  const rejectedEntries = [];
  let importedCount = 0;
  let skippedCount = 0;

  for (const rawEntry of decryptedPayload.entries) {
    if (!rawEntry.id || (!rawEntry.ciphertext && !rawEntry.data)) {
      rejectedEntries.push(rawEntry.id || 'unknown_entry_id');
      continue;
    }

    let finalId = rawEntry.id;
    const type = rawEntry.type || 'login';
    const category = rawEntry.category || 'cat-personal';
    const androidPackage = rawEntry.androidPackage || '';
    const isFavorite = Boolean(rawEntry.isFavorite);
    const createdAt = rawEntry.createdAt || Date.now();
    const updatedAt = rawEntry.updatedAt || Date.now();

    const exists = existingIdMap.has(finalId);
    if (exists) {
      if (conflictStrategy === 'skip') {
        skippedCount++;
        continue;
      } else if (conflictStrategy === 'keep_both') {
        finalId = crypto.randomUUID();
      }
      // 'overwrite' keeps finalId
    }

    // Determine encryption of the imported entry:
    let finalIv;
    let finalCiphertext;

    if (activeVek && rawEntry.data) {
      // Re-encrypt with active vault's VEK and finalId as AAD
      const encrypted = await encryptEntry(rawEntry.data, activeVek, finalId, type);
      finalIv = encrypted.iv;
      finalCiphertext = encrypted.ciphertext;
    } else if (activeVek && finalId !== rawEntry.id && rawEntry.ciphertext && rawEntry.iv) {
      // ID changed: try to decrypt with active VEK using original ID and re-encrypt
      try {
        const origCiphertext = safeBase64ToArrayBuffer(rawEntry.ciphertext);
        const origIv = safeBase64ToUint8Array(rawEntry.iv);
        const decryptedData = await decryptEntry(origCiphertext, origIv, activeVek, rawEntry.id, type);
        const reEncrypted = await encryptEntry(decryptedData, activeVek, finalId, type);
        finalIv = reEncrypted.iv;
        finalCiphertext = reEncrypted.ciphertext;
      } catch (e) {
        finalIv = safeBase64ToUint8Array(rawEntry.iv);
        finalCiphertext = safeBase64ToArrayBuffer(rawEntry.ciphertext);
      }
    } else {
      finalIv = safeBase64ToUint8Array(rawEntry.iv);
      finalCiphertext = safeBase64ToArrayBuffer(rawEntry.ciphertext);
    }

    entriesToInsert.push({
      id: finalId,
      type,
      iv: finalIv,
      ciphertext: finalCiphertext,
      category,
      androidPackage,
      isFavorite,
      createdAt,
      updatedAt,
      syncVersion: 1,
      isDeleted: false,
      deletedAt: null,
    });
    importedCount++;
  }

  // 5. ATOMIC TRANSACTION: Commit all changes in a single database transaction
  const storeNames = [STORES.ENTRIES, STORES.CATEGORIES];
  const shouldRestoreMeta = (!existingMeta || conflictStrategy === 'overwrite') && decryptedPayload.vault;
  if (shouldRestoreMeta) {
    storeNames.push(STORES.VAULT_META);
  }

  await runTransaction(storeNames, 'readwrite', async (stores) => {
    // Restore vault meta under canonical 'master' key if restoring onto fresh vault
    if (shouldRestoreMeta && stores[STORES.VAULT_META]) {
      const v = decryptedPayload.vault;
      stores[STORES.VAULT_META].put({
        ...(existingMeta || {}),
        id: 'master',
        vaultFormatVersion: v.vaultFormatVersion || 1,
        cryptoVersion: v.cryptoVersion || 1,
        salt: safeBase64ToArrayBuffer(v.salt),
        encryptedVEK: safeBase64ToArrayBuffer(v.encryptedVEK),
        recoverySalt: safeBase64ToArrayBuffer(v.recoverySalt),
        encryptedVEK_recovery: safeBase64ToArrayBuffer(v.encryptedVEK_recovery),
        createdAt: v.createdAt || Date.now(),
        settings: v.settings || existingMeta?.settings || {},
        failedAttempts: 0,
        lastFailedAt: 0,
      });
    }

    // Insert categories from backup
    if (Array.isArray(decryptedPayload.categories)) {
      for (const cat of decryptedPayload.categories) {
        stores[STORES.CATEGORIES].put(cat);
      }
    }

    // Insert entries
    for (const entry of entriesToInsert) {
      stores[STORES.ENTRIES].put(entry);
    }
  });

  // 6. Post-import synchronization: Rebuild search index, sync AutoFill & push to Cloud Sync if linked
  if (activeVek) {
    try {
      const allEntries = await getAllEntries();
      await buildSearchIndex(allEntries, activeVek);
      syncAllVaultCredentialsToNative(activeVek).catch(() => {});
    } catch (e) {
      // Non-fatal background sync
    }
  }

  if (existingMeta?.cloudLinked && importedCount > 0) {
    try {
      const { queueAllLocalEntriesForSync } = await import('./device-trust.js');
      const { syncNow } = await import('./sync-engine.js');
      await queueAllLocalEntriesForSync();
      syncNow().catch(() => {});
    } catch (e) {}
  }

  return {
    importedCount,
    skippedCount,
    rejectedEntries,
    warning,
  };
}

/**
 * Downloads or saves the exported backup file.
 * - On Android / Native: Saves to device cache/documents and opens the native Share Sheet.
 * - On Web / Browser: Creates a Blob and initiates a browser file download.
 * 
 * @param {string} backupJsonContent 
 * @returns {Promise<{ success: boolean, filename: string, uri?: string, cancelled?: boolean }>}
 */
export async function downloadBackupFile(backupJsonContent) {
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const filename = `vaultguard-backup-${timestamp}.json`;

  // Native Android Platform Check
  const isNative = typeof Capacitor !== 'undefined' && Capacitor.isNativePlatform && Capacitor.isNativePlatform();

  if (isNative) {
    try {
      // 1. Write the encrypted backup file to device Cache
      const fileResult = await Filesystem.writeFile({
        path: filename,
        data: backupJsonContent,
        directory: Directory.Cache,
        encoding: Encoding.UTF8,
      });

      // 2. Open Android system share sheet so user can save to Files, Drive, email, etc.
      await Share.share({
        title: 'VaultGuard Encrypted Backup',
        text: 'VaultGuard Encrypted Vault Backup',
        url: fileResult.uri,
        dialogTitle: 'Save Encrypted Vault Backup',
      });

      return { success: true, uri: fileResult.uri, filename };
    } catch (err) {
      // User cancelling the share sheet is normal user flow, not an error
      if (err?.message?.includes('canceled') || err?.message?.includes('dismissed') || err?.message?.includes('closed')) {
        return { success: true, cancelled: true, filename };
      }
      throw new Error(`Failed to save backup on device: ${err.message}`);
    }
  } else if (typeof document !== 'undefined') {
    // Browser fallback
    const blob = new Blob([backupJsonContent], { type: 'application/json' });
    const url = URL.createObjectURL(blob);

    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);

    return { success: true, filename };
  } else {
    // Node / headless test environment
    return { success: true, filename };
  }
}

/**
 * Downloads or natively shares a text file (such as a recovery key) on Android or web.
 * On Android, writes to cache and opens system share/save dialog so user can save to Files, Drive, etc.
 * On browser, initiates standard file download.
 * 
 * @param {string} filename 
 * @param {string} textContent 
 * @param {string} [dialogTitle='Save Recovery Key']
 * @returns {Promise<{ success: boolean, uri?: string, cancelled?: boolean }>}
 */
export async function downloadTextFile(filename, textContent, dialogTitle = 'Save Recovery Key') {
  const isNative = typeof Capacitor !== 'undefined' && Capacitor.isNativePlatform && Capacitor.isNativePlatform();

  if (isNative) {
    try {
      const fileResult = await Filesystem.writeFile({
        path: filename,
        data: textContent,
        directory: Directory.Cache,
        encoding: Encoding.UTF8,
      });

      await Share.share({
        title: dialogTitle,
        text: textContent,
        url: fileResult.uri,
        dialogTitle,
      });

      return { success: true, uri: fileResult.uri, filename };
    } catch (err) {
      if (err?.message?.includes('canceled') || err?.message?.includes('dismissed') || err?.message?.includes('closed')) {
        return { success: true, cancelled: true, filename };
      }
      throw new Error(`Failed to save file on device: ${err.message}`);
    }
  } else if (typeof document !== 'undefined') {
    const blob = new Blob([textContent], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    return { success: true, filename };
  } else {
    return { success: true, filename };
  }
}

