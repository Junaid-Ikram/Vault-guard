/**
 * VaultGuard — Key Derivation Function (kdf.js)
 * 
 * Uses standard Web Crypto PBKDF2-SHA256 with 600,000 iterations and 16-byte random salts.
 * Generates Key Encryption Keys (KEK) for AES-KW wrapping and AES-GCM backup keys.
 */

import { utf8Encode } from './encoding.js';

export const PBKDF2_ITERATIONS = 600000;
export const SALT_BYTE_LENGTH = 16;
export const HASH_ALGORITHM = 'SHA-256';

/**
 * Generates a cryptographically secure random salt.
 * @param {number} [byteLength=16] 
 * @returns {Uint8Array}
 */
export function generateSalt(byteLength = SALT_BYTE_LENGTH) {
  const salt = new Uint8Array(byteLength);
  crypto.getRandomValues(salt);
  return salt;
}

/**
 * Imports a password string as a raw key for PBKDF2 derivation.
 * @param {string} password 
 * @returns {Promise<CryptoKey>}
 */
async function importPasswordKey(password) {
  const passwordBytes = utf8Encode(password);
  return crypto.subtle.importKey(
    'raw',
    passwordBytes,
    { name: 'PBKDF2' },
    false, // non-extractable
    ['deriveKey', 'deriveBits']
  );
}

/**
 * Derives a 256-bit AES-KW Key Encryption Key (KEK) from a password and salt.
 * Used to wrap and unwrap the Vault Encryption Key (VEK).
 * 
 * @param {string} password - Master password or recovery key string
 * @param {Uint8Array} salt - 16-byte random salt
 * @param {number} [iterations=600000] - Iteration count
 * @returns {Promise<CryptoKey>} Derived AES-KW CryptoKey
 */
export async function deriveKEK(password, salt, iterations = PBKDF2_ITERATIONS) {
  if (!password || typeof password !== 'string') {
    throw new Error('Password must be a non-empty string');
  }
  if (!salt || !(salt instanceof Uint8Array) || salt.byteLength < 16) {
    throw new Error('Salt must be a Uint8Array of at least 16 bytes');
  }

  const baseKey = await importPasswordKey(password);

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: iterations,
      hash: HASH_ALGORITHM,
    },
    baseKey,
    {
      name: 'AES-KW',
      length: 256,
    },
    false, // non-extractable
    ['wrapKey', 'unwrapKey']
  );
}

/**
 * Derives a 256-bit AES-GCM key from a backup password and salt.
 * Used for encrypting and decrypting authenticated backup files.
 * 
 * @param {string} backupPassword 
 * @param {Uint8Array} salt 
 * @param {number} [iterations=600000] 
 * @returns {Promise<CryptoKey>}
 */
export async function deriveBackupKey(backupPassword, salt, iterations = PBKDF2_ITERATIONS) {
  if (!backupPassword || typeof backupPassword !== 'string') {
    throw new Error('Backup password must be a non-empty string');
  }
  if (!salt || !(salt instanceof Uint8Array) || salt.byteLength < 16) {
    throw new Error('Salt must be a Uint8Array of at least 16 bytes');
  }

  const baseKey = await importPasswordKey(backupPassword);

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: iterations,
      hash: HASH_ALGORITHM,
    },
    baseKey,
    {
      name: 'AES-GCM',
      length: 256,
    },
    false, // non-extractable
    ['encrypt', 'decrypt']
  );
}
