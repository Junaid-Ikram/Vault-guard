/**
 * VaultGuard — Key Hierarchy & Lifecycle Manager (key-manager.js)
 * 
 * Implements the full Master Password / Recovery Key → KEK → VEK lifecycle.
 * Error handling normalizes crypto exceptions to prevent information leakage.
 */

import { generateSalt, deriveKEK } from './kdf.js';
import { generateVEK, wrapVEK, unwrapVEK } from './key-wrap.js';
import { base32Encode, formatRecoveryKey, parseRecoveryKey } from './encoding.js';

export const RECOVERY_KEY_BYTES = 32; // 256 bits of entropy

/**
 * Generates a fresh random recovery key.
 * @returns {string} Human-friendly formatted Base32 recovery key (e.g. "ABCDE-FGHIJ-...")
 */
export function generateRandomRecoveryKey() {
  const bytes = new Uint8Array(RECOVERY_KEY_BYTES);
  crypto.getRandomValues(bytes);
  return formatRecoveryKey(bytes);
}

/**
 * Creates the complete cryptographic key hierarchy for a new vault.
 * 
 * 1. Generates a random 256-bit VEK (Vault Encryption Key).
 * 2. Derives a KEK from the user's master password + random salt.
 * 3. Wraps the VEK using the password KEK.
 * 4. Generates a random 256-bit recovery key + random recovery salt.
 * 5. Derives a recovery KEK and wraps the same VEK.
 * 
 * @param {string} masterPassword 
 * @returns {Promise<{
 *   salt: Uint8Array,
 *   encryptedVEK: ArrayBuffer,
 *   recoveryKey: string,
 *   recoverySalt: Uint8Array,
 *   encryptedVEK_recovery: ArrayBuffer,
 *   vek: CryptoKey
 * }>}
 */
export async function createVaultKeys(masterPassword) {
  if (!masterPassword || typeof masterPassword !== 'string' || masterPassword.length < 8) {
    throw new Error('Master password must be at least 8 characters');
  }

  // 1. Generate master salt & derive password KEK
  const salt = generateSalt();
  const passwordKEK = await deriveKEK(masterPassword, salt);

  // 2. Generate random 256-bit VEK
  const vek = await generateVEK();

  // 3. Wrap VEK with password KEK
  const encryptedVEK = await wrapVEK(vek, passwordKEK);

  // 4. Generate recovery key, recovery salt, & derive recovery KEK
  const recoveryKey = generateRandomRecoveryKey();
  const normalizedRecoveryKey = parseRecoveryKey(recoveryKey);
  const recoverySalt = generateSalt();
  const recoveryKEK = await deriveKEK(normalizedRecoveryKey, recoverySalt);

  // 5. Wrap same VEK with recovery KEK
  const encryptedVEK_recovery = await wrapVEK(vek, recoveryKEK);

  return {
    salt,
    encryptedVEK,
    recoveryKey,
    recoverySalt,
    encryptedVEK_recovery,
    vek,
  };
}

/**
 * Unlocks the vault using the master password.
 * Normalizes any AES-KW unwrap failure to a generic "Incorrect password" error.
 * 
 * @param {string} masterPassword 
 * @param {Uint8Array} salt 
 * @param {ArrayBuffer|Uint8Array} encryptedVEK 
 * @returns {Promise<{ vek: CryptoKey, kek: CryptoKey }>}
 */
export async function unlockWithPassword(masterPassword, salt, encryptedVEK) {
  try {
    const kek = await deriveKEK(masterPassword, salt);
    const vek = await unwrapVEK(encryptedVEK, kek);
    return { vek, kek };
  } catch (error) {
    // Web Crypto throws OperationError on failed unwrap.
    // SECURITY RULE: Always normalize to generic message, never leak internal error.
    throw new Error('Incorrect password');
  }
}

/**
 * Unlocks the vault using the recovery key.
 * Normalizes any unwrap failure to "Invalid recovery key".
 * 
 * @param {string} recoveryKeyString 
 * @param {Uint8Array} recoverySalt 
 * @param {ArrayBuffer|Uint8Array} encryptedVEK_recovery 
 * @returns {Promise<{ vek: CryptoKey, kek: CryptoKey }>}
 */
export async function unlockWithRecoveryKey(recoveryKeyString, recoverySalt, encryptedVEK_recovery) {
  try {
    const normalizedKey = parseRecoveryKey(recoveryKeyString);
    if (!normalizedKey || normalizedKey.length < 16) {
      throw new Error('Invalid recovery key format');
    }

    const recoveryKEK = await deriveKEK(normalizedKey, recoverySalt);
    const vek = await unwrapVEK(encryptedVEK_recovery, recoveryKEK);
    return { vek, kek: recoveryKEK };
  } catch (error) {
    throw new Error('Invalid recovery key');
  }
}

/**
 * Changes the vault's master password (O(1) operation).
 * Derives a new KEK from the new password and re-wraps the existing VEK.
 * Entries remain untouched.
 * 
 * @param {CryptoKey} vek - Current in-memory VEK
 * @param {string} newMasterPassword 
 * @returns {Promise<{ newSalt: Uint8Array, newEncryptedVEK: ArrayBuffer }>}
 */
export async function changeMasterPassword(vek, newMasterPassword) {
  if (!vek) {
    throw new Error('Vault must be unlocked to change master password');
  }
  if (!newMasterPassword || typeof newMasterPassword !== 'string' || newMasterPassword.length < 8) {
    throw new Error('New master password must be at least 8 characters');
  }

  const newSalt = generateSalt();
  const newKEK = await deriveKEK(newMasterPassword, newSalt);
  const newEncryptedVEK = await wrapVEK(vek, newKEK);

  return {
    newSalt,
    newEncryptedVEK,
  };
}

/**
 * Regenerates the vault's recovery key (O(1) operation).
 * Generates a new recovery key and re-wraps the existing VEK.
 * 
 * @param {CryptoKey} vek - Current in-memory VEK
 * @returns {Promise<{
 *   newRecoveryKey: string,
 *   newRecoverySalt: Uint8Array,
 *   newEncryptedVEK_recovery: ArrayBuffer
 * }>}
 */
export async function regenerateRecoveryKey(vek) {
  if (!vek) {
    throw new Error('Vault must be unlocked to regenerate recovery key');
  }

  const newRecoveryKey = generateRandomRecoveryKey();
  const normalizedKey = parseRecoveryKey(newRecoveryKey);
  const newRecoverySalt = generateSalt();
  const newRecoveryKEK = await deriveKEK(normalizedKey, newRecoverySalt);
  const newEncryptedVEK_recovery = await wrapVEK(vek, newRecoveryKEK);

  return {
    newRecoveryKey,
    newRecoverySalt,
    newEncryptedVEK_recovery,
  };
}

/**
 * Checks whether two CryptoKey instances hold identical raw 256-bit key material.
 * Prevents false inequality caused by Web Crypto generating distinct DOM object wrappers.
 * 
 * @param {CryptoKey} key1 
 * @param {CryptoKey} key2 
 * @returns {Promise<boolean>}
 */
export async function areKeysEqual(key1, key2) {
  if (!key1 || !key2) return false;
  if (key1 === key2) return true;
  try {
    const raw1 = new Uint8Array(await crypto.subtle.exportKey('raw', key1));
    const raw2 = new Uint8Array(await crypto.subtle.exportKey('raw', key2));
    if (raw1.length !== raw2.length) return false;
    let diff = 0;
    for (let i = 0; i < raw1.length; i++) {
      diff |= raw1[i] ^ raw2[i];
    }
    return diff === 0;
  } catch (e) {
    return false;
  }
}

