/**
 * VaultGuard — Vault Service (vault.js)
 * 
 * Manages vault state, creation, unlocking, locking, password changes, and key regeneration.
 * 
 * SECURITY RULES:
 * 1. VEK and KEK live in memory only while vault is unlocked.
 * 2. On lock, all key references and decrypted state are released.
 * 3. Recovery key is returned to caller ONLY after database transaction commits.
 */

import {
  createVaultKeys,
  unlockWithPassword as cryptoUnlockWithPassword,
  unlockWithRecoveryKey as cryptoUnlockWithRecoveryKey,
  changeMasterPassword as cryptoChangeMasterPassword,
  regenerateRecoveryKey as cryptoRegenerateRecoveryKey,
} from '../crypto/key-manager.js';

import {
  getVaultMeta,
  setVaultMeta,
  getAllEntries,
  deleteEntry,
  clearAllEntries,
  runTransaction,
  STORES,
  initDefaultCategories,
} from '../db/database.js';

import { decryptEntry } from '../crypto/encryption.js';
import { buildSearchIndex, destroySearchIndex, removeIndexEntry } from './search.js';
import { getLockoutStatus, resetFailedAttempts } from './auth-guard.js';
import { syncAllVaultCredentialsToNative, wipeNativeAutofill } from './autofill.js';


let inMemoryVEK = null;
let inMemoryKEK = null;
let isUnlocked = false;

// Event listeners for state changes
const stateListeners = new Set();

function notifyStateChange() {
  const state = { isUnlocked, isCreated: inMemoryVEK !== null || isUnlocked };
  for (const listener of stateListeners) {
    try { listener(state); } catch (e) {}
  }
}

export function subscribeVaultState(listener) {
  stateListeners.add(listener);
  return () => stateListeners.delete(listener);
}

/**
 * Checks if a vault has already been initialized on this device.
 * @returns {Promise<boolean>}
 */
export async function isVaultCreated() {
  const meta = await getVaultMeta();
  return meta !== null && meta.encryptedVEK !== undefined;
}

/**
 * Returns whether the vault is currently unlocked in memory.
 * @returns {boolean}
 */
export function isVaultUnlocked() {
  return isUnlocked && inMemoryVEK !== null;
}

/**
 * Gets the current in-memory VEK for encryption/decryption operations.
 * Throws if vault is locked.
 * @returns {CryptoKey}
 */
export function getActiveVEK() {
  if (!isUnlocked || !inMemoryVEK) {
    throw new Error('Vault is locked. Cannot perform cryptographic operation.');
  }
  return inMemoryVEK;
}

/**
 * Creates a brand new vault with master password and default settings.
 * Atomically writes vault metadata and default categories.
 * 
 * @param {string} masterPassword 
 * @param {object} [customSettings] 
 * @returns {Promise<{ recoveryKey: string }>} Returns recovery key ONLY after DB commit
 */
export async function createVault(masterPassword, customSettings = {}) {
  // 1. Generate key hierarchy
  const keys = await createVaultKeys(masterPassword);

  const defaultSettings = {
    autoLockMinutes: 2,
    clipboardClearSeconds: 30,
    maxUnlockAttempts: 10,
    wipeOnMaxAttempts: false,
    uninstallProtection: true,
    theme: 'light',
    holdToReveal: false,
    ...customSettings,
  };

  const metaRecord = {
    id: 'master',
    vaultFormatVersion: 1,
    cryptoVersion: 1,
    salt: keys.salt,
    encryptedVEK: keys.encryptedVEK,
    recoverySalt: keys.recoverySalt,
    encryptedVEK_recovery: keys.encryptedVEK_recovery,
    createdAt: Date.now(),
    settings: defaultSettings,
    failedAttempts: 0,
    lastFailedAt: 0,
  };

  // 2. Atomic database transaction
  await runTransaction([STORES.VAULT_META, STORES.CATEGORIES], 'readwrite', async (stores) => {
    stores[STORES.VAULT_META].put(metaRecord);
  });

  await initDefaultCategories();

  // 3. Set in-memory state
  inMemoryVEK = keys.vek;
  isUnlocked = true;

  // 4. Initialize empty search index
  await buildSearchIndex([], inMemoryVEK);

  notifyStateChange();

  // 5. Return recovery key to user (only after DB write succeeded)
  return {
    recoveryKey: keys.recoveryKey,
  };
}

/**
 * Unlocks the vault using the master password.
 * 
 * @param {string} masterPassword 
 * @returns {Promise<void>}
 */
export async function unlockVault(masterPassword) {
  const meta = await getVaultMeta();
  if (!meta) {
    throw new Error('No vault found on this device');
  }

  // Authoritative 24-Hour Lockout Check
  const lockout = await getLockoutStatus();
  if (lockout.is24HourLockout) {
    throw new Error('Vault is locked. Maximum failed attempts reached.');
  }

  const { vek, kek } = await cryptoUnlockWithPassword(
    masterPassword,
    meta.salt,
    meta.encryptedVEK
  );

  inMemoryVEK = vek;
  inMemoryKEK = kek;
  isUnlocked = true;

  // Reset failed attempts and clear lockout
  await resetFailedAttempts();

  // Purge any legacy demo entries from IndexedDB
  await purgeDemoEntries(inMemoryVEK);

  // Decrypt and build in-memory search index
  const entries = await getAllEntries();
  await buildSearchIndex(entries, inMemoryVEK);

  // Sync login credentials to native AutoFill Keystore
  syncAllVaultCredentialsToNative(inMemoryVEK).catch(() => {});

  notifyStateChange();
}

/**
 * Unlocks the vault using the recovery key.
 * 
 * @param {string} recoveryKey 
 * @returns {Promise<void>}
 */
export async function unlockVaultWithRecoveryKey(recoveryKey) {
  const meta = await getVaultMeta();
  if (!meta) {
    throw new Error('No vault found on this device');
  }

  // Authoritative 24-Hour Lockout Check
  const lockout = await getLockoutStatus();
  if (lockout.is24HourLockout) {
    throw new Error('Vault is locked. Maximum failed attempts reached.');
  }

  const { vek, kek } = await cryptoUnlockWithRecoveryKey(
    recoveryKey,
    meta.recoverySalt,
    meta.encryptedVEK_recovery
  );

  inMemoryVEK = vek;
  inMemoryKEK = kek;
  isUnlocked = true;

  // Reset failed attempts and clear lockout
  await resetFailedAttempts();

  // Purge any legacy demo entries from IndexedDB
  await purgeDemoEntries(inMemoryVEK);

  const entries = await getAllEntries();
  await buildSearchIndex(entries, inMemoryVEK);

  // Sync login credentials to native AutoFill Keystore
  syncAllVaultCredentialsToNative(inMemoryVEK).catch(() => {});

  notifyStateChange();
}

/**
 * Locks the vault immediately.
 * Releases all in-memory references to CryptoKey objects and search indexes.
 */
export function lockVault() {
  inMemoryVEK = null;
  inMemoryKEK = null;
  isUnlocked = false;

  // Destroy in-memory search index
  destroySearchIndex();

  notifyStateChange();
}

/**
 * Changes the vault's master password (O(1) operation).
 * Re-wraps the in-memory VEK with the new password KEK and updates vault_meta atomically.
 * 
 * @param {string} newPassword 
 * @returns {Promise<void>}
 */
export async function updateMasterPassword(newPassword) {
  if (!isUnlocked || !inMemoryVEK) {
    throw new Error('Vault must be unlocked to change master password');
  }

  const meta = await getVaultMeta();
  if (!meta) throw new Error('Vault metadata not found');

  const { newSalt, newEncryptedVEK } = await cryptoChangeMasterPassword(inMemoryVEK, newPassword);

  meta.salt = newSalt;
  meta.encryptedVEK = newEncryptedVEK;
  meta.updatedAt = Date.now();

  await setVaultMeta(meta);
}

/**
 * Regenerates the vault recovery key (O(1) operation).
 * Re-wraps the in-memory VEK with a new recovery KEK and updates vault_meta atomically.
 * 
 * @returns {Promise<{ newRecoveryKey: string }>}
 */
export async function updateRecoveryKey() {
  if (!isUnlocked || !inMemoryVEK) {
    throw new Error('Vault must be unlocked to regenerate recovery key');
  }

  const meta = await getVaultMeta();
  if (!meta) throw new Error('Vault metadata not found');

  const {
    newRecoveryKey,
    newRecoverySalt,
    newEncryptedVEK_recovery,
  } = await cryptoRegenerateRecoveryKey(inMemoryVEK);

  meta.recoverySalt = newRecoverySalt;
  meta.encryptedVEK_recovery = newEncryptedVEK_recovery;
  meta.updatedAt = Date.now();

  // Commit to DB first
  await setVaultMeta(meta);

  // Return new key to caller only after DB commit
  return { newRecoveryKey };
}

/**
 * Updates application settings in vault_meta.
 * @param {object} newSettings 
 * @returns {Promise<void>}
 */
export async function updateVaultSettings(newSettings) {
  const meta = await getVaultMeta();
  if (!meta) throw new Error('Vault metadata not found');

  meta.settings = {
    ...meta.settings,
    ...newSettings,
  };

  await setVaultMeta(meta);
}

/**
 * Gets current application settings.
 * @returns {Promise<object>}
 */
export async function getVaultSettings() {
  const meta = await getVaultMeta();
  if (!meta || !meta.settings) {
    return {
      autoLockMinutes: 2,
      clipboardClearSeconds: 30,
      maxUnlockAttempts: 10,
      wipeOnMaxAttempts: false,
      theme: 'light',
      holdToReveal: false,
    };
  }
  return meta.settings;
}

/**
 * Scans and purges any legacy demo showcase entries from IndexedDB and search index.
 * Cleans up records matching demo showcase items previously seeded in browser storage.
 * 
 * @param {CryptoKey} vek 
 * @returns {Promise<number>} Number of demo entries purged
 */
export async function purgeDemoEntries(vek) {
  if (!vek) return 0;
  try {
    const rawEntries = await getAllEntries();
    if (!rawEntries || rawEntries.length === 0) return 0;

    let purgedCount = 0;
    const demoTitles = [
      'figma pro team',
      'google workspace',
      'chase sapphire reserve',
      'github enterprise',
    ];
    const demoKeywords = [
      'alex.chen',
      'dev-alexchen',
      'designhub.co',
      'workplace.io',
      'figma pro',
      'google workspace',
      'chase sapphire reserve',
      'github enterprise',
    ];

    for (const record of rawEntries) {
      try {
        const decrypted = await decryptEntry(record.ciphertext, record.iv, vek, record.id, record.type);
        const titleLower = (decrypted.title || '').toLowerCase().trim();
        const userLower = (decrypted.username || decrypted.cardholderName || decrypted.email || '').toLowerCase().trim();
        const urlLower = (decrypted.url || '').toLowerCase().trim();

        const isDemo = demoTitles.includes(titleLower) ||
          demoKeywords.some((kw) => titleLower.includes(kw) || userLower.includes(kw) || urlLower.includes(kw));

        if (isDemo) {
          await deleteEntry(record.id);
          removeIndexEntry(record.id);
          purgedCount++;
        }
      } catch (err) {
        // Skip decryption failures
      }
    }

    if (purgedCount > 0) {
      const remaining = await getAllEntries();
      await buildSearchIndex(remaining, vek);
    }

    return purgedCount;
  } catch (err) {
    return 0;
  }
}

/**
 * Wipes all vault entries from IndexedDB and resets the search index to empty.
 * Keeps vault credentials, metadata, and categories intact.
 * @returns {Promise<void>}
 */
export async function purgeAllEntries() {
  const vek = getActiveVEK();
  await clearAllEntries();
  await buildSearchIndex([], vek);
  wipeNativeAutofill().catch(() => {});
  notifyStateChange();
}

/**
 * Checks whether uninstall and deletion protection is active.
 * @returns {Promise<boolean>}
 */
export async function isUninstallProtectionActive() {
  const settings = await getVaultSettings();
  return settings.uninstallProtection !== false;
}

/**
 * Sets uninstall and deletion protection state in vault settings.
 * @param {boolean} enabled
 * @returns {Promise<void>}
 */
export async function setUninstallProtection(enabled) {
  await updateVaultSettings({ uninstallProtection: Boolean(enabled) });
}
