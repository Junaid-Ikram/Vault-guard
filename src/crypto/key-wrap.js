/**
 * VaultGuard — Key Wrapping & VEK Management (key-wrap.js)
 * 
 * Implements AES-KW (AES Key Wrap) for wrapping and unwrapping the Vault Encryption Key (VEK).
 * The VEK is a 256-bit AES-GCM key used for all vault entry encryption/decryption.
 */

/**
 * Generates a fresh, cryptographically random 256-bit AES-GCM Vault Encryption Key (VEK).
 * The key is extractable only so it can be wrapped into persistent storage.
 * 
 * @returns {Promise<CryptoKey>}
 */
export async function generateVEK() {
  return crypto.subtle.generateKey(
    {
      name: 'AES-GCM',
      length: 256,
    },
    true, // extractable for AES-KW wrapping
    ['encrypt', 'decrypt']
  );
}

/**
 * Wraps a VEK using an AES-KW Key Encryption Key (KEK).
 * 
 * @param {CryptoKey} vek - The AES-GCM Vault Encryption Key
 * @param {CryptoKey} kek - The AES-KW Key Encryption Key derived from password/recovery key
 * @returns {Promise<ArrayBuffer>} The wrapped (encrypted) key bytes
 */
export async function wrapVEK(vek, kek) {
  if (!vek || !kek) {
    throw new Error('Both VEK and KEK are required for key wrapping');
  }

  return crypto.subtle.wrapKey(
    'raw',
    vek,
    kek,
    { name: 'AES-KW' }
  );
}

/**
 * Unwraps an encrypted VEK using an AES-KW Key Encryption Key (KEK).
 * If the KEK is incorrect or the wrapped bytes are corrupted, Web Crypto throws an OperationError.
 * 
 * @param {ArrayBuffer|Uint8Array} wrappedBytes - The wrapped VEK bytes
 * @param {CryptoKey} kek - The AES-KW Key Encryption Key
 * @returns {Promise<CryptoKey>} The unwrapped AES-GCM VEK ready for entry encryption
 */
export async function unwrapVEK(wrappedBytes, kek) {
  if (!wrappedBytes || !kek) {
    throw new Error('Both wrappedBytes and KEK are required for key unwrapping');
  }

  const buffer = wrappedBytes instanceof Uint8Array ? wrappedBytes.buffer : wrappedBytes;

  return crypto.subtle.unwrapKey(
    'raw',
    buffer,
    kek,
    { name: 'AES-KW' },
    {
      name: 'AES-GCM',
      length: 256,
    },
    true, // extractable so VEK can be re-wrapped during password change and recovery regeneration
    ['encrypt', 'decrypt']
  );
}
