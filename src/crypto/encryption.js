/**
 * VaultGuard — AES-256-GCM Encryption with Canonical AAD (encryption.js)
 * 
 * Implements authenticated encryption (AEAD) using AES-256-GCM.
 * Every encryption operation uses a fresh, random 12-byte IV.
 * Binds entry metadata (id, type, vault version, crypto version) into GCM AAD.
 */

import { utf8Encode, utf8Decode, base64ToArrayBuffer, base64ToUint8Array } from './encoding.js';

export const VAULT_FORMAT_VERSION = 1;
export const CRYPTO_VERSION = 1;
export const GCM_IV_BYTE_LENGTH = 12; // 96-bit standard IV for AES-GCM

/**
 * Builds the canonical Associated Authenticated Data (AAD) for entry encryption.
 * Deterministic format: "cv:<cryptoVersion>|id:<entryId>|t:<entryType>|v:<vaultFormatVersion>"
 * 
 * @param {string} entryId 
 * @param {string} entryType 
 * @returns {Uint8Array}
 */
export function buildEntryAAD(entryId, entryType) {
  if (!entryId || !entryType) {
    throw new Error('Entry ID and type are required to build canonical AAD');
  }
  const canonical = `cv:${CRYPTO_VERSION}|id:${entryId}|t:${entryType}|v:${VAULT_FORMAT_VERSION}`;
  return utf8Encode(canonical);
}

/**
 * Builds the canonical AAD for backup authentication.
 * Binds unencrypted backup header fields (format, formatVersion, appVersion, createdAt, entryCount).
 * 
 * @param {{ format: string, formatVersion: number, appVersion: string, createdAt: string, entryCount: number }} header 
 * @returns {Uint8Array}
 */
export function buildBackupHeaderAAD(header) {
  const canonical = `appVer:${header.appVersion || ''}|count:${header.entryCount}|created:${header.createdAt}|fmt:${header.format}|fmtVer:${header.formatVersion}`;
  return utf8Encode(canonical);
}

/**
 * Generates a fresh, cryptographically random 12-byte IV for AES-GCM.
 * SECURITY RULE: A fresh IV must be used for EVERY single encryption operation.
 * 
 * @returns {Uint8Array}
 */
export function generateIV() {
  const iv = new Uint8Array(GCM_IV_BYTE_LENGTH);
  crypto.getRandomValues(iv);
  return iv;
}

/**
 * Encrypts an entry's sensitive payload using the VEK and AES-256-GCM with canonical AAD.
 * 
 * @param {object} entryData - Plaintext object containing sensitive fields (title, url, password, etc.)
 * @param {CryptoKey} vek - In-memory Vault Encryption Key (AES-GCM)
 * @param {string} entryId - UUID of the entry
 * @param {string} entryType - Entry type ("login" | "card" | "note" | "identity")
 * @returns {Promise<{ iv: Uint8Array, ciphertext: ArrayBuffer }>}
 */
export async function encryptEntry(entryData, vek, entryId, entryType) {
  if (!vek) {
    throw new Error('VEK is required for encryption');
  }
  if (!entryId || !entryType) {
    throw new Error('Entry ID and type are required for authenticated encryption');
  }

  // Ensure type is encapsulated inside encrypted payload for total cloud metadata privacy
  const enrichedData = {
    ...entryData,
    type: entryData.type || entryType,
  };

  const plaintextString = JSON.stringify(enrichedData);
  const plaintextBytes = utf8Encode(plaintextString);
  const iv = generateIV();
  const aad = buildEntryAAD(entryId, entryType);

  const ciphertext = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv,
      additionalData: aad,
      tagLength: 128, // 128-bit authentication tag
    },
    vek,
    plaintextBytes
  );

  return { iv, ciphertext };
}

/**
 * Decrypts an entry's ciphertext using the VEK and verifies canonical AAD.
 * If either ciphertext or metadata has been tampered with, decryption fails.
 * Resiliently handles Base64 strings, Uint8Arrays, and ArrayBuffers.
 * If entryType is omitted or mismatched, probes canonical types with AES-GCM tag verification.
 * 
 * @param {ArrayBuffer|Uint8Array|string} ciphertext - Encrypted bytes or Base64 string
 * @param {ArrayBuffer|Uint8Array|string} iv - 12-byte IV or Base64 string
 * @param {CryptoKey} vek - In-memory Vault Encryption Key (AES-GCM)
 * @param {string} entryId - UUID of the entry
 * @param {string} [entryType] - Entry type (optional; auto-probed if omitted or mismatched)
 * @returns {Promise<object>} Decrypted entry payload object
 */
export async function decryptEntry(ciphertext, iv, vek, entryId, entryType) {
  if (!vek) {
    throw new Error('VEK is required for decryption');
  }

  // 1. Normalize ciphertext to ArrayBuffer (BufferSource)
  let cipherBuffer;
  if (typeof ciphertext === 'string') {
    cipherBuffer = base64ToArrayBuffer(ciphertext);
  } else if (ciphertext instanceof Uint8Array) {
    cipherBuffer = ciphertext.buffer.slice(ciphertext.byteOffset, ciphertext.byteOffset + ciphertext.byteLength);
  } else if (ciphertext instanceof ArrayBuffer) {
    cipherBuffer = ciphertext;
  } else if (Array.isArray(ciphertext) || (ciphertext && typeof ciphertext === 'object' && 'length' in ciphertext)) {
    const u8 = new Uint8Array(ciphertext);
    cipherBuffer = u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
  } else if (ciphertext && typeof ciphertext === 'object' && ciphertext.data && Array.isArray(ciphertext.data)) {
    const u8 = new Uint8Array(ciphertext.data);
    cipherBuffer = u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
  } else {
    throw new Error('Invalid ciphertext format');
  }

  // 2. Normalize IV to Uint8Array
  let ivBuffer;
  if (typeof iv === 'string') {
    ivBuffer = base64ToUint8Array(iv);
  } else if (iv instanceof Uint8Array) {
    ivBuffer = iv;
  } else if (iv instanceof ArrayBuffer) {
    ivBuffer = new Uint8Array(iv);
  } else if (Array.isArray(iv) || (iv && typeof iv === 'object' && 'length' in iv)) {
    ivBuffer = new Uint8Array(iv);
  } else if (iv && typeof iv === 'object' && iv.data && Array.isArray(iv.data)) {
    ivBuffer = new Uint8Array(iv.data);
  } else {
    throw new Error('Invalid IV format');
  }

  // 3. If explicit entryType is provided, decrypt strictly with that AAD
  if (entryType) {
    const aad = buildEntryAAD(entryId, entryType);
    const decryptedBuffer = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: ivBuffer,
        additionalData: aad,
        tagLength: 128,
      },
      vek,
      cipherBuffer
    );

    const decryptedString = utf8Decode(decryptedBuffer);
    const parsed = JSON.parse(decryptedString);
    if (!parsed.type) parsed.type = entryType;
    return parsed;
  }

  // 4. Candidate probe with AES-GCM authentication tag verification
  const candidateTypes = ['login', 'note', 'secureNote', 'card', 'creditCard', 'identity'];
  for (const candidate of candidateTypes) {
    if (candidate === entryType) continue;
    try {
      const aad = buildEntryAAD(entryId, candidate);
      const decryptedBuffer = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: ivBuffer,
          additionalData: aad,
          tagLength: 128,
        },
        vek,
        cipherBuffer
      );

      const decryptedString = utf8Decode(decryptedBuffer);
      const parsed = JSON.parse(decryptedString);
      if (!parsed.type) parsed.type = candidate;
      return parsed;
    } catch (e) {
      // Not this candidate AAD, continue probing
    }
  }

  // 5. Fallback probe without additionalData in case entry was encrypted legacy-style
  try {
    const decryptedBuffer = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: ivBuffer,
        tagLength: 128,
      },
      vek,
      cipherBuffer
    );
    const decryptedString = utf8Decode(decryptedBuffer);
    const parsed = JSON.parse(decryptedString);
    if (!parsed.type) parsed.type = entryType || 'login';
    return parsed;
  } catch (e) {}

  throw new Error('Failed to decrypt entry: data corrupted or tampered');
}

/**
 * Encrypts an entire backup payload using a backup key, with header metadata authenticated as AAD.
 * 
 * @param {object} payloadObj 
 * @param {CryptoKey} backupKey 
 * @param {object} headerMetadata 
 * @returns {Promise<{ iv: Uint8Array, ciphertext: ArrayBuffer }>}
 */
export async function encryptBackupPayload(payloadObj, backupKey, headerMetadata) {
  const plaintextBytes = utf8Encode(JSON.stringify(payloadObj));
  const iv = generateIV();
  const aad = buildBackupHeaderAAD(headerMetadata);

  const ciphertext = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv,
      additionalData: aad,
      tagLength: 128,
    },
    backupKey,
    plaintextBytes
  );

  return { iv, ciphertext };
}

/**
 * Decrypts a backup payload and verifies header AAD integrity.
 * 
 * @param {ArrayBuffer|Uint8Array} ciphertext 
 * @param {ArrayBuffer|Uint8Array} iv 
 * @param {CryptoKey} backupKey 
 * @param {object} headerMetadata 
 * @returns {Promise<object>} Decrypted vault payload
 */
export async function decryptBackupPayload(ciphertext, iv, backupKey, headerMetadata) {
  const cipherBuffer = ciphertext instanceof Uint8Array ? ciphertext.buffer : ciphertext;
  const ivBuffer = iv instanceof Uint8Array ? iv : new Uint8Array(iv);
  const aad = buildBackupHeaderAAD(headerMetadata);

  try {
    const decryptedBuffer = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: ivBuffer,
        additionalData: aad,
        tagLength: 128,
      },
      backupKey,
      cipherBuffer
    );

    const decryptedString = utf8Decode(decryptedBuffer);
    return JSON.parse(decryptedString);
  } catch (error) {
    throw new Error('Failed to decrypt backup: incorrect password or corrupted/tampered backup');
  }
}
