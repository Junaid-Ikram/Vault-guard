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
  // CRITICAL: Fresh vault creation must start completely isolated from any prior cloud session!
  try {
    const { clearPersistedCloudAuthSession } = await import('./cloud-auth.js');
    await clearPersistedCloudAuthSession().catch(() => {});
  } catch (e) {}

  try {
    const { stopRemoteSyncListener } = await import('./sync-engine.js');
    stopRemoteSyncListener();
  } catch (e) {}

  // Preserve or initialize the persistent device identity.
  // IMPORTANT: Do NOT rotate the device ID here! Device identity is tied to the physical
  // hardware and must survive vault recreation. Rotating causes re-login to the same cloud
  // account on the same device to be incorrectly treated as a new/second device.
  // rotateDeviceId() is reserved ONLY for explicit revocation re-enrollment flows.
  let freshDeviceId = null;
  try {
    const { initDeviceIdentity, getDeviceId } = await import('../crypto/device-identity.js');
    await initDeviceIdentity().catch(() => {});
    freshDeviceId = getDeviceId();
  } catch (e) {}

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
    vaultId: typeof crypto !== 'undefined' && crypto.randomUUID ? crypto.randomUUID() : `vault-${Date.now()}`,
    deviceId: freshDeviceId,
    vekVersion: 1,
    cloudLinked: false,
    isRevoked: false,
    revokedAt: null,
    passwordChangeVersion: 1,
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

  // If cloud-linked and another device rotated the VEK, adopt the latest cloud envelope seamlessly
  if (meta.cloudLinked && meta.vaultId) {
    try {
      const { getFirebaseDb } = await import('./firebase-config.js');
      const db = getFirebaseDb();
      if (db) {
        const { doc, getDoc } = await import('firebase/firestore');
        const vSnap = await getDoc(doc(db, 'vaults', meta.vaultId)).catch(() => null);
        const vData = vSnap && vSnap.exists() ? vSnap.data() : null;
        if (vData && vData.vekVersion > (meta.vekVersion || 1) && vData.masterSalt && vData.masterWrappedVEK) {
          const { base64ToArrayBuffer } = await import('../crypto/encoding.js');
          const rotSalt = new Uint8Array(base64ToArrayBuffer(vData.masterSalt));
          const rotWrapped = base64ToArrayBuffer(vData.masterWrappedVEK);
          const rotated = await cryptoUnlockWithPassword(masterPassword, rotSalt, rotWrapped).catch(() => null);
          if (rotated && rotated.vek) {
            if (!Array.isArray(meta.envelopes)) meta.envelopes = [];
            meta.envelopes.push({ salt: meta.salt, encryptedVEK: meta.encryptedVEK, timestamp: Date.now() });
            meta.salt = rotSalt;
            meta.encryptedVEK = rotWrapped;
            meta.vekVersion = vData.vekVersion;
            await setVaultMeta(meta);
            inMemoryVEK = rotated.vek;
            inMemoryKEK = rotated.kek;
          }
        }
      }
    } catch (e) {}
  }

  // Self-heal and verify all entries with activeVEK
  await healAndVerifyAllEntries(inMemoryVEK, masterPassword);

  // Decrypt and build in-memory search index
  const entries = await getAllEntries();
  await buildSearchIndex(entries, inMemoryVEK);

  // Sync login credentials to native AutoFill Keystore
  syncAllVaultCredentialsToNative(inMemoryVEK).catch(() => {});

  // If cloud-linked, ensure zero-knowledge Master Password envelope is backed up to Firestore and trigger sync
  if (meta.cloudLinked && meta.vaultId) {
    try {
      import('./device-trust.js')
        .then((dt) => {
          if (typeof dt.setupVaultMasterKeyCloudEnvelope === 'function') {
            dt.setupVaultMasterKeyCloudEnvelope({
              vaultId: meta.vaultId,
              masterPassword,
              activeVEK: inMemoryVEK,
              cachedSalt: meta.salt,
              cachedWrappedVEK: meta.encryptedVEK,
            }).catch(() => {});
          }
        })
        .catch(() => {});

      import('./sync-engine.js')
        .then(async (se) => {
          if (typeof se.pullAllRemoteEntries === 'function') {
            await se.pullAllRemoteEntries().catch(() => {});
          }
          if (typeof se.syncNow === 'function') {
            se.syncNow().catch(() => {});
          }
        })
        .catch(() => {});
    } catch (e) {}
  }

  notifyStateChange();
}

/**
 * Directly sets the vault into unlocked state with a verified active VEK
 * (used by cloud enrollment, device pairing, and backup restore flows).
 * 
 * @param {CryptoKey} vek 
 * @param {string} [masterPassword] 
 * @returns {Promise<void>}
 */
export async function setVaultUnlockedState(vek, masterPassword = '') {
  inMemoryVEK = vek;
  isUnlocked = true;
  await resetFailedAttempts();

  const meta = await getVaultMeta();
  if (meta && meta.cloudLinked && meta.vaultId && masterPassword) {
    try {
      import('./device-trust.js')
        .then((dt) => {
          if (typeof dt.setupVaultMasterKeyCloudEnvelope === 'function') {
            dt.setupVaultMasterKeyCloudEnvelope({
              vaultId: meta.vaultId,
              masterPassword,
              activeVEK: inMemoryVEK,
            }).catch(() => {});
          }
        })
        .catch(() => {});
    } catch (e) {}
  }

  // Heal and verify all entries to repair any records encrypted under older keys
  await healAndVerifyAllEntries(inMemoryVEK, masterPassword);

  const entries = await getAllEntries();
  await buildSearchIndex(entries, inMemoryVEK);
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
 * Re-wraps the in-memory VEK with the new password KEK, syncs the cloud envelope,
 * heals & verifies all entries, and updates vault_meta atomically.
 * 
 * @param {string} newPassword 
 * @returns {Promise<void>}
 */
export async function updateMasterPassword(newPassword) {
  if (!isUnlocked || !inMemoryVEK) {
    throw new Error('Vault must be unlocked to change master password');
  }
  if (!newPassword || typeof newPassword !== 'string' || newPassword.length < 8) {
    throw new Error('New master password must be at least 8 characters');
  }

  const meta = await getVaultMeta();
  if (!meta) throw new Error('Vault metadata not found');

  const { newSalt, newEncryptedVEK } = await cryptoChangeMasterPassword(inMemoryVEK, newPassword);

  // Update in-memory KEK
  try {
    const { deriveKEK } = await import('../crypto/kdf.js');
    inMemoryKEK = await deriveKEK(newPassword, newSalt);
  } catch (e) {}

  // Preserve prior envelope to enable zero-knowledge backward compatibility
  if (!Array.isArray(meta.envelopes)) meta.envelopes = [];
  if (meta.salt && meta.encryptedVEK) {
    meta.envelopes.push({
      salt: meta.salt,
      encryptedVEK: meta.encryptedVEK,
      timestamp: Date.now(),
    });
    if (meta.envelopes.length > 5) meta.envelopes.shift();
  }

  meta.salt = newSalt;
  meta.encryptedVEK = newEncryptedVEK;
  meta.updatedAt = Date.now();
  meta.passwordChangeVersion = (meta.passwordChangeVersion || 1) + 1;

  await setVaultMeta(meta);

  // If cloud-linked, update the cloud envelope in Firestore immediately
  if (meta.cloudLinked && meta.vaultId) {
    try {
      const { setupVaultMasterKeyCloudEnvelope } = await import('./device-trust.js');
      await setupVaultMasterKeyCloudEnvelope({
        vaultId: meta.vaultId,
        masterPassword: newPassword,
        activeVEK: inMemoryVEK,
        cachedSalt: newSalt,
        cachedWrappedVEK: newEncryptedVEK,
      });
    } catch (e) {
      console.warn('[Vault] Failed to update cloud master key envelope on password change:', e.message);
    }
  }

  // Heal & verify all entries so none are corrupted or left with stale keys
  await healAndVerifyAllEntries(inMemoryVEK, newPassword);

  // Rebuild search index and sync native autofill
  const entries = await getAllEntries();
  await buildSearchIndex(entries, inMemoryVEK);
  syncAllVaultCredentialsToNative(inMemoryVEK).catch(() => {});

  notifyStateChange();
}

/**
 * Scans all stored local entries and heals any that fail decryption with activeVEK.
 * Attempts decryption using candidate keys (e.g. from cloud master key envelope)
 * and candidate AAD types. When recovered, automatically re-encrypts with activeVEK and updates DB.
 * 
 * @param {CryptoKey} activeVEK 
 * @param {string} [masterPassword] 
 * @returns {Promise<{ healed: number, verified: number }>}
 */
/**
 * Scans all stored local entries and heals any that fail decryption with activeVEK.
 * Attempts decryption using candidate keys across all local and cloud envelopes (meta,
 * cloud vault doc, cloud user doc, and all device envelopes) against candidate passwords
 * (including active master password and user-supplied previous candidate passwords).
 * When recovered, automatically re-encrypts with activeVEK, updates IndexedDB, pushes
 * updates to Firestore, and refreshes the search index.
 * 
 * @param {CryptoKey} activeVEK 
 * @param {string} [masterPassword] 
 * @param {string} [customCandidatePassword]
 * @returns {Promise<{ healed: number, verified: number }>}
 */
export async function healAndVerifyAllEntries(activeVEK, masterPassword = null, customCandidatePassword = null) {
  if (!activeVEK) return { healed: 0, verified: 0 };
  let entries = [];
  try {
    entries = await getAllEntries(true);
  } catch (e) {
    return { healed: 0, verified: 0 };
  }

  if (!entries || entries.length === 0) return { healed: 0, verified: 0 };

  const { encryptEntry, decryptEntry } = await import('../crypto/encryption.js');
  const { saveEntryAtomic } = await import('../db/database.js');
  const { base64ToArrayBuffer } = await import('../crypto/encoding.js');
  const { deriveKEK } = await import('../crypto/kdf.js');
  const { unwrapVEK } = await import('../crypto/key-wrap.js');
  const { areKeysEqual } = await import('../crypto/key-manager.js');

  let healed = 0;
  let verified = 0;
  const healedEntries = [];
  const meta = await getVaultMeta();

  // Determine candidate passwords to test (strictly in-memory: active session or explicitly user-entered)
  const candidatePasswords = Array.from(new Set([
    masterPassword,
    customCandidatePassword,
  ].filter((p) => typeof p === 'string' && p.trim().length >= 8)));

  // Collect candidate envelopes (salt & optional wrappedVEK)
  const candidateEnvelopes = [];

  const addEnvelope = (rawSalt, rawWrapped, source) => {
    if (!rawSalt) return;
    try {
      let saltBytes;
      if (typeof rawSalt === 'string') {
        saltBytes = new Uint8Array(base64ToArrayBuffer(rawSalt));
      } else if (rawSalt instanceof Uint8Array) {
        saltBytes = rawSalt;
      } else if (rawSalt instanceof ArrayBuffer) {
        saltBytes = new Uint8Array(rawSalt);
      } else if (Array.isArray(rawSalt)) {
        saltBytes = new Uint8Array(rawSalt);
      } else if (rawSalt && typeof rawSalt === 'object' && rawSalt.data && Array.isArray(rawSalt.data)) {
        saltBytes = new Uint8Array(rawSalt.data);
      } else {
        return;
      }

      let wrappedBytes = null;
      if (rawWrapped) {
        if (typeof rawWrapped === 'string') {
          wrappedBytes = base64ToArrayBuffer(rawWrapped);
        } else if (rawWrapped instanceof ArrayBuffer) {
          wrappedBytes = rawWrapped;
        } else if (rawWrapped instanceof Uint8Array) {
          wrappedBytes = rawWrapped.buffer.slice(rawWrapped.byteOffset, rawWrapped.byteOffset + rawWrapped.byteLength);
        } else if (Array.isArray(rawWrapped)) {
          const u8 = new Uint8Array(rawWrapped);
          wrappedBytes = u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
        } else if (rawWrapped && typeof rawWrapped === 'object' && rawWrapped.data && Array.isArray(rawWrapped.data)) {
          const u8 = new Uint8Array(rawWrapped.data);
          wrappedBytes = u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
        }
      }

      candidateEnvelopes.push({ saltBytes, wrappedBytes, source });
    } catch (e) {}
  };

  // 1. Local meta envelopes
  if (meta) {
    if (meta.salt) addEnvelope(meta.salt, meta.encryptedVEK, 'meta.master');
    if (meta.recoverySalt) addEnvelope(meta.recoverySalt, meta.encryptedVEK_recovery, 'meta.recovery');
    if (Array.isArray(meta.envelopes)) {
      for (const env of meta.envelopes) {
        addEnvelope(env.salt, env.encryptedVEK, 'meta.envelopes');
      }
    }
  }

  // 2. Cloud envelopes from Firestore
  try {
    const { getFirebaseDb, getFirebaseAuth } = await import('./firebase-config.js');
    const db = getFirebaseDb();
    const auth = getFirebaseAuth();
    const uid = auth?.currentUser?.uid;
    const vaultId = meta?.vaultId || uid;

    if (db && vaultId) {
      const { doc, getDoc, collection, getDocs } = await import('firebase/firestore');

      // 2a. Vault document
      try {
        const vSnap = await getDoc(doc(db, 'vaults', vaultId));
        if (vSnap.exists()) {
          const vData = vSnap.data() || {};
          if (vData.masterSalt) addEnvelope(vData.masterSalt, vData.masterWrappedVEK, 'firestore.vault.master');
          if (vData.recoverySalt) addEnvelope(vData.recoverySalt, vData.recoveryWrappedVEK, 'firestore.vault.recovery');
          if (vData.salt) addEnvelope(vData.salt, vData.encryptedVEK, 'firestore.vault.salt');
        }
      } catch (e) {}

      // 2b. User document
      if (uid) {
        try {
          const uSnap = await getDoc(doc(db, 'users', uid));
          if (uSnap.exists()) {
            const uData = uSnap.data() || {};
            if (uData.masterSalt) addEnvelope(uData.masterSalt, uData.masterWrappedVEK, 'firestore.user.master');
            if (uData.recoverySalt) addEnvelope(uData.recoverySalt, uData.recoveryWrappedVEK, 'firestore.user.recovery');
          }
        } catch (e) {}
      }

      // 2c. All device documents in /vaults/{vaultId}/devices
      try {
        const devicesCol = collection(db, 'vaults', vaultId, 'devices');
        const devSnaps = await getDocs(devicesCol);
        for (const dDoc of devSnaps.docs) {
          const dData = dDoc.data() || {};
          if (dData.deviceSalt) addEnvelope(dData.deviceSalt, dData.wrappedVEK, `firestore.device.${dDoc.id}`);
          if (dData.salt) addEnvelope(dData.salt, dData.encryptedVEK, `firestore.device.${dDoc.id}.salt`);
        }
      } catch (e) {}
    }
  } catch (e) {}

  // 3. Generate candidate keys from (passwords x envelopes)
  const rawCandidateKeys = [];
  for (const env of candidateEnvelopes) {
    for (const pwd of candidatePasswords) {
      try {
        const kek = await deriveKEK(pwd, env.saltBytes);
        rawCandidateKeys.push(kek);

        if (env.wrappedBytes) {
          try {
            const unwrapped = await unwrapVEK(env.wrappedBytes, kek);
            if (unwrapped) {
              rawCandidateKeys.push(unwrapped);
            }
          } catch (uErr) {}
        }
      } catch (dErr) {}
    }
  }

  // 4. Deduplicate candidate keys and filter out activeVEK
  const candidateKeys = [];
  for (const key of rawCandidateKeys) {
    if (!key) continue;
    try {
      const isSameAsActive = await areKeysEqual(key, activeVEK);
      if (isSameAsActive) continue;

      let isDup = false;
      for (const existing of candidateKeys) {
        if (await areKeysEqual(key, existing)) {
          isDup = true;
          break;
        }
      }
      if (!isDup) {
        candidateKeys.push(key);
      }
    } catch (e) {}
  }

  for (const entry of entries) {
    if (!entry || !entry.id || !entry.ciphertext || !entry.iv) continue;
    if (entry.isDeleted) continue;

    let decrypted = null;
    let effectiveType = entry.type || 'login';

    // 1. Try with activeVEK
    try {
      decrypted = await decryptEntry(entry.ciphertext, entry.iv, activeVEK, entry.id, entry.type);
      verified++;
    } catch (e1) {
      try {
        decrypted = await decryptEntry(entry.ciphertext, entry.iv, activeVEK, entry.id, null);
        if (decrypted) {
          effectiveType = decrypted.type || effectiveType;
          entry.type = effectiveType;
          await saveEntryAtomic(entry, { operation: 'update' });
          verified++;
        }
      } catch (e2) {}
    }

    // 2. If activeVEK failed, try candidateKeys (self-healing)
    if (!decrypted && candidateKeys.length > 0) {
      for (const candKey of candidateKeys) {
        try {
          decrypted = await decryptEntry(entry.ciphertext, entry.iv, candKey, entry.id, entry.type);
        } catch (e3) {
          try {
            decrypted = await decryptEntry(entry.ciphertext, entry.iv, candKey, entry.id, null);
          } catch (e4) {}
        }

        if (decrypted) {
          try {
            effectiveType = decrypted.type || entry.type || 'login';
            const { iv: newIv, ciphertext: newCipher } = await encryptEntry(decrypted, activeVEK, entry.id, effectiveType);
            entry.iv = newIv;
            entry.ciphertext = newCipher;
            entry.type = effectiveType;
            entry.title = decrypted.title || entry.title;
            entry.updatedAt = Date.now();
            entry.syncStatus = 'pending';
            await saveEntryAtomic(entry, { operation: 'update' });
            healedEntries.push(entry);
            healed++;
            break;
          } catch (e5) {
            console.warn('[Vault] Failed to re-encrypt healed entry:', e5.message);
          }
        }
      }
    }
  }

  // 5. Post-healing: rebuild search index, sync to Firestore, and notify UI
  if (healed > 0) {
    console.log(`[Vault] Successfully healed and re-wrapped ${healed} entries!`);

    const refreshedEntries = await getAllEntries();
    await buildSearchIndex(refreshedEntries, activeVEK);

    // saveEntryAtomic already queued each healed entry into sync_queue; trigger immediate sync
    try {
      const { syncNow } = await import('./sync-engine.js');
      await syncNow().catch(() => {});
    } catch (e) {}

    syncAllVaultCredentialsToNative(activeVEK).catch(() => {});

    try {
      window.dispatchEvent(new CustomEvent('vaultguard:entries-healed', {
        detail: { healed, verified }
      }));
      window.dispatchEvent(new CustomEvent('vaultguard:vault-updated'));
    } catch (e) {}
    notifyStateChange();
  }

  return { healed, verified };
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
    // Match strictly by seeded demo user/domain fixtures so real user accounts (e.g. Google Workspace, Chase, Figma, GitHub) are never deleted
    const demoFixtureTokens = [
      'alex.chen@designhub.co',
      'dev-alexchen',
      'designhub.co',
      'workplace.io',
    ];

    for (const record of rawEntries) {
      try {
        const decrypted = await decryptEntry(record.ciphertext, record.iv, vek, record.id, record.type);
        const userLower = (decrypted.username || decrypted.cardholderName || decrypted.email || '').toLowerCase().trim();
        const urlLower = (decrypted.url || '').toLowerCase().trim();

        const isDemo = demoFixtureTokens.some((tok) => userLower.includes(tok) || urlLower.includes(tok));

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
 * Permanently purges all unreadable / corrupted entries from IndexedDB, search index,
 * native autofill, and Cloud Firestore.
 * 
 * @returns {Promise<number>} Number of corrupted entries permanently purged
 */
export async function purgeAllCorruptedEntries() {
  const vek = getActiveVEK();
  const allEntries = await getAllEntries(true);
  if (!allEntries || allEntries.length === 0) return 0;

  const { decryptEntry } = await import('../crypto/encryption.js');
  const { deleteEntry } = await import('../db/database.js');
  const { removeIndexEntry, buildSearchIndex } = await import('./search.js');
  const { deleteCredentialFromNative } = await import('./autofill.js');
  const { enqueueSyncOperation } = await import('../db/sync-queue.js');
  const { drainSyncQueue } = await import('./sync-engine.js');

  const meta = await getVaultMeta();
  const isCloud = Boolean(meta?.cloudLinked);
  const vaultId = meta?.vaultId;

  let purgedCount = 0;
  for (const entry of allEntries) {
    if (!entry || !entry.id) continue;
    let isDecrypted = false;
    if (vek && entry.ciphertext && entry.iv) {
      try {
        const payload = await decryptEntry(entry.ciphertext, entry.iv, vek, entry.id, entry.type);
        if (payload) isDecrypted = true;
      } catch (err) {
        try {
          const fallback = await decryptEntry(entry.ciphertext, entry.iv, vek, entry.id, null);
          if (fallback) isDecrypted = true;
        } catch (fErr) {
          isDecrypted = false;
        }
      }
    }

    if (!isDecrypted) {
      try {
        await deleteEntry(entry.id);
        removeIndexEntry(entry.id);
        deleteCredentialFromNative(entry.id).catch(() => {});

        if (isCloud) {
          try {
            const { getFirebaseDb, getFirebaseAuth } = await import('./firebase-config.js');
            const db = getFirebaseDb();
            const auth = getFirebaseAuth();
            const uid = auth?.currentUser?.uid;
            if (db) {
              const { doc, deleteDoc } = await import('firebase/firestore');
              if (vaultId) {
                await deleteDoc(doc(db, 'vaults', vaultId, 'entries', entry.id)).catch(() => {});
              }
              if (uid && uid !== vaultId) {
                await deleteDoc(doc(db, 'vaults', uid, 'entries', entry.id)).catch(() => {});
              }
            }
          } catch (cloudErr) {
            console.warn('[Vault] Cloud purge doc error:', cloudErr);
          }

          try {
            await enqueueSyncOperation('entry', entry.id, 'delete', {});
          } catch (qErr) {}
        }

        purgedCount++;
      } catch (delErr) {
        console.error('[Vault] Error purging corrupted entry:', entry.id, delErr);
      }
    }
  }

  if (purgedCount > 0) {
    if (isCloud) {
      drainSyncQueue().catch(() => {});
    }
    const remaining = await getAllEntries();
    await buildSearchIndex(remaining, vek);
    notifyStateChange();
  }

  return purgedCount;
}

/**
 * Wipes all vault entries from IndexedDB, resets search index, wipes native autofill,
 * and if cloud-linked, permanently purges all entries from Firestore as well.
 * Keeps vault credentials, metadata, and categories intact.
 * @param {boolean} [purgeCloud=true]
 * @returns {Promise<void>}
 */
export async function purgeAllEntries(purgeCloud = true) {
  const vek = getActiveVEK();
  const meta = await getVaultMeta();
  const isCloud = Boolean(meta?.cloudLinked);
  const vaultId = meta?.vaultId;

  // If cloud-linked and purgeCloud requested, remove all entries from Firestore
  if (isCloud && purgeCloud) {
    try {
      const { getFirebaseDb, getFirebaseAuth } = await import('./firebase-config.js');
      const db = getFirebaseDb();
      const auth = getFirebaseAuth();
      const uid = auth?.currentUser?.uid;
      if (db) {
        const { collection, getDocs, doc, deleteDoc } = await import('firebase/firestore');
        const vIds = new Set([vaultId, uid].filter(Boolean));
        for (const vId of vIds) {
          const colRef = collection(db, 'vaults', vId, 'entries');
          const snaps = await getDocs(colRef).catch(() => ({ docs: [] }));
          for (const d of snaps.docs) {
            await deleteDoc(doc(db, 'vaults', vId, 'entries', d.id)).catch(() => {});
          }
        }
      }
    } catch (e) {
      console.warn('[Vault] Cloud purgeAllEntries note:', e.message);
    }
  }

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
