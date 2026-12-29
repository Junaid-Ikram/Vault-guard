/**
 * VaultGuard — Authenticated ECDH Key Exchange & Transcript Binding (ecdh.js)
 * 
 * Implements ephemeral ECDH (P-256) key exchange with HKDF-SHA256 and authenticated
 * transcript binding for secure, zero-leakage device pairing.
 * 
 * SECURITY INVARIANTS:
 * 1. Single-use ephemeral keypairs bound strictly to a pairing session (max 10 minutes TTL).
 * 2. Transcript binding incorporates vaultId, requestId, device IDs, and public keys
 *    to prevent session confusion, cross-session splicing, and relay attacks.
 * 3. VEK payload is wrapped with AES-256-GCM using canonical AAD bound to vaultId,
 *    requestId, and vekVersion.
 * 4. Memory hygiene zeroizes temporary plaintext buffers after key derivation.
 */

import {
  arrayBufferToBase64,
  base64ToArrayBuffer,
  utf8Encode,
} from './encoding.js';

export const ECDH_CURVE = 'P-256';
export const HKDF_HASH = 'SHA-256';
export const PAIRING_PROTOCOL_VERSION = '1';

/**
 * Generates an ephemeral single-use ECDH P-256 keypair for device pairing.
 * @returns {Promise<CryptoKeyPair>}
 */
export async function generateEphemeralECDHKeyPair() {
  return crypto.subtle.generateKey(
    {
      name: 'ECDH',
      namedCurve: ECDH_CURVE,
    },
    true, // extractable for export and derivation
    ['deriveKey', 'deriveBits']
  );
}

/**
 * Exports an ECDH public key to a Base64-encoded SPKI string.
 * @param {CryptoKey} publicKey 
 * @returns {Promise<string>}
 */
export async function exportECDHPublicKey(publicKey) {
  if (!publicKey) {
    throw new Error('Public key is required for export');
  }
  const spkiBuffer = await crypto.subtle.exportKey('spki', publicKey);
  return arrayBufferToBase64(spkiBuffer);
}

/**
 * Imports an ECDH public key from a Base64-encoded SPKI string.
 * @param {string} base64Spki 
 * @returns {Promise<CryptoKey>}
 */
export async function importECDHPublicKey(base64Spki) {
  if (!base64Spki || typeof base64Spki !== 'string') {
    throw new Error('Valid base64Spki string is required for public key import');
  }

  const spkiBuffer = base64ToArrayBuffer(base64Spki);
  return crypto.subtle.importKey(
    'spki',
    spkiBuffer,
    {
      name: 'ECDH',
      namedCurve: ECDH_CURVE,
    },
    true,
    []
  );
}

/**
 * Builds the canonical session transcript binding string.
 * Binds all pairing parameters to guarantee that both devices share identical session context.
 * 
 * @param {object} params
 * @param {string} params.vaultId
 * @param {string} params.requestId
 * @param {string} params.deviceAId
 * @param {string} params.deviceBId
 * @param {string} params.publicKeyA_Base64
 * @param {string} params.publicKeyB_Base64
 * @param {string} [params.protocolVersion]
 * @returns {string}
 */
export function buildPairingTranscript({
  vaultId,
  requestId,
  deviceAId,
  deviceBId,
  publicKeyA_Base64,
  publicKeyB_Base64,
  protocolVersion = PAIRING_PROTOCOL_VERSION,
}) {
  if (!vaultId || !requestId || !deviceAId || !deviceBId || !publicKeyA_Base64 || !publicKeyB_Base64) {
    throw new Error('All transcript parameters (vaultId, requestId, deviceAId, deviceBId, publicKeyA, publicKeyB) are required');
  }

  return [
    'VaultGuard-Device-Pairing-v1',
    vaultId,
    requestId,
    deviceAId,
    deviceBId,
    publicKeyA_Base64,
    publicKeyB_Base64,
    `protocolVersion=${protocolVersion}`,
  ].join('|');
}

/**
 * Derives an AES-GCM-256 pairing session key from the ECDH shared secret
 * using HKDF-SHA256 bound to the canonical session transcript.
 * 
 * @param {object} params
 * @param {CryptoKey} params.localPrivateKey - Local ephemeral ECDH private key
 * @param {CryptoKey} params.remotePublicKey - Remote peer's ephemeral ECDH public key
 * @param {string} params.transcriptString - Canonical transcript string
 * @returns {Promise<CryptoKey>} Derived AES-GCM-256 session key
 */
export async function derivePairingKey({
  localPrivateKey,
  remotePublicKey,
  transcriptString,
}) {
  if (!localPrivateKey || !remotePublicKey || !transcriptString) {
    throw new Error('localPrivateKey, remotePublicKey, and transcriptString are required to derive pairing key');
  }

  // 1. Derive 256 bits of shared secret via ECDH
  const sharedBits = await crypto.subtle.deriveBits(
    {
      name: 'ECDH',
      public: remotePublicKey,
    },
    localPrivateKey,
    256
  );

  // 2. Import raw shared secret into HKDF
  const hkdfKey = await crypto.subtle.importKey(
    'raw',
    sharedBits,
    'HKDF',
    false,
    ['deriveKey']
  );

  // 3. Derive 256-bit AES-GCM session key bound to transcript
  const infoBytes = utf8Encode(transcriptString);
  const salt = new Uint8Array(32); // 32-byte zero salt; security provided by high-entropy ECDH shared secret

  const pairingKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: HKDF_HASH,
      salt: salt,
      info: infoBytes,
    },
    hkdfKey,
    {
      name: 'AES-GCM',
      length: 256,
    },
    false,
    ['encrypt', 'decrypt']
  );

  // Zeroize temporary shared bits buffer
  new Uint8Array(sharedBits).fill(0);

  return pairingKey;
}

/**
 * Builds canonical Authenticated Associated Data (AAD) for the VEK transfer payload.
 * 
 * @param {string} vaultId 
 * @param {string} requestId 
 * @param {number} vekVersion 
 * @returns {Uint8Array}
 */
export function buildVekTransferAAD(vaultId, requestId, vekVersion) {
  const aadString = `vek-transfer|${vaultId}|${requestId}|${vekVersion}`;
  return utf8Encode(aadString);
}

/**
 * Wraps the raw VEK using the derived pairing key and AES-256-GCM with canonical AAD.
 * Executed on Approver Device (Device A).
 * 
 * @param {object} params
 * @param {CryptoKey|Uint8Array|ArrayBuffer} params.vek - In-memory VEK
 * @param {CryptoKey} params.pairingKey - Derived AES-GCM pairing key
 * @param {string} params.vaultId
 * @param {string} params.requestId
 * @param {number} [params.vekVersion=1]
 * @returns {Promise<{ iv: string, wrappedPayload: string }>}
 */
export async function wrapVEKForPairing({
  vek,
  pairingKey,
  vaultId,
  requestId,
  vekVersion = 1,
}) {
  if (!vek || !pairingKey || !vaultId || !requestId) {
    throw new Error('vek, pairingKey, vaultId, and requestId are required to wrap VEK');
  }

  // Extract raw VEK bytes
  let rawVekBytes;
  if (vek instanceof Uint8Array) {
    rawVekBytes = vek;
  } else if (vek instanceof ArrayBuffer) {
    rawVekBytes = new Uint8Array(vek);
  } else {
    rawVekBytes = new Uint8Array(await crypto.subtle.exportKey('raw', vek));
  }

  // Generate 12-byte IV for AES-GCM
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);

  const aad = buildVekTransferAAD(vaultId, requestId, vekVersion);

  const ciphertext = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv,
      additionalData: aad,
      tagLength: 128,
    },
    pairingKey,
    rawVekBytes
  );

  // Zeroize sensitive raw bytes from RAM
  rawVekBytes.fill(0);

  return {
    iv: arrayBufferToBase64(iv),
    wrappedPayload: arrayBufferToBase64(ciphertext),
  };
}

/**
 * Unwraps the encrypted VEK using the derived pairing key and verifies canonical AAD.
 * Executed on Requestor Device (Device B).
 * 
 * @param {object} params
 * @param {string} params.wrappedPayload - Base64 ciphertext
 * @param {string} params.iv - Base64 12-byte IV
 * @param {CryptoKey} params.pairingKey - Derived AES-GCM pairing key
 * @param {string} params.vaultId
 * @param {string} params.requestId
 * @param {number} [params.vekVersion=1]
 * @returns {Promise<{ vek: CryptoKey, rawBytes: Uint8Array }>}
 */
export async function unwrapVEKFromPairing({
  wrappedPayload,
  iv,
  pairingKey,
  vaultId,
  requestId,
  vekVersion = 1,
}) {
  if (!wrappedPayload || !iv || !pairingKey || !vaultId || !requestId) {
    throw new Error('wrappedPayload, iv, pairingKey, vaultId, and requestId are required to unwrap VEK');
  }

  const cipherBuffer = base64ToArrayBuffer(wrappedPayload);
  const ivBytes = new Uint8Array(base64ToArrayBuffer(iv));
  const aad = buildVekTransferAAD(vaultId, requestId, vekVersion);

  try {
    const decryptedBuffer = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: ivBytes,
        additionalData: aad,
        tagLength: 128,
      },
      pairingKey,
      cipherBuffer
    );

    const rawBytes = new Uint8Array(decryptedBuffer);

    // Import as AES-GCM-256 VEK
    const vek = await crypto.subtle.importKey(
      'raw',
      rawBytes,
      {
        name: 'AES-GCM',
        length: 256,
      },
      true, // extractable so it can be wrapped with local KEK
      ['encrypt', 'decrypt']
    );

    return { vek, rawBytes };
  } catch (error) {
    throw new Error('Failed to unwrap VEK: pairing key mismatch or corrupted/tampered payload');
  }
}
