/**
 * VaultGuard — Hardware-Backed Device Identity & Authentication Service (device-identity.js)
 * 
 * Provides a persistent, hardware-backed cryptographic identity for each installation:
 * - Persistent Device ID: Stable UUID v4 identifying the physical device.
 * - Persistent Device Identity Key: ECDSA P-256 (secp256r1) with SHA-256.
 * - Android Keystore hardware protection: Private key is non-extractable and never leaves Keystore.
 * - WebCrypto fallback for web/testing: Non-extractable WebCrypto ECDSA key stored in dedicated IndexedDB.
 * - Used for: Server-verified trusted device layer, signed device pairing, and device revocation.
 * 
 * SEPARATION PRINCIPLE:
 * This persistent device identity key is separate from the future single-use ephemeral X25519 pairing key.
 */

import { Capacitor } from '@capacitor/core';
import { VaultGuardAutofill } from '../services/autofill.js';
import {
  arrayBufferToBase64,
  base64ToArrayBuffer,
  base64ToUint8Array,
  utf8Encode,
} from './encoding.js';

export const DEVICE_KEY_ALGORITHM = 'ECDSA-P256-SHA256';
const DEVICE_ID_STORAGE_KEY = 'vaultguard_device_id';
const IDENTITY_DB_NAME = 'vaultguard_identity_db';
const IDENTITY_STORE = 'identity_keys';

let cachedDeviceId = null;
let cachedWebKeyPair = null;

/**
 * Checks if running on native Android environment.
 * @returns {boolean}
 */
export function isNativeAndroid() {
  return typeof Capacitor !== 'undefined' && Capacitor.isNativePlatform && Capacitor.isNativePlatform();
}

/**
 * Initializes the persistent hardware-backed device identity.
 * On native Android, queries the persistent Settings.Secure.ANDROID_ID
 * derived UUID so that the device ID remains identical across app uninstalls.
 * 
 * @returns {Promise<string>} Stable device identifier
 */
export async function initDeviceIdentity() {
  if (cachedDeviceId && !cachedDeviceId.startsWith('dev-')) {
    return cachedDeviceId;
  }

  // 1. Try reading from persistent localStorage
  if (typeof localStorage !== 'undefined') {
    try {
      const stored = localStorage.getItem(DEVICE_ID_STORAGE_KEY);
      if (stored && typeof stored === 'string' && stored.length >= 16 && !stored.startsWith('dev-')) {
        cachedDeviceId = stored;
        return cachedDeviceId;
      }
    } catch (e) {}
  }

  // 2. On native Android, query persistent hardware ID (e.g. fresh install or reinstall)
  if (isNativeAndroid()) {
    try {
      const res = await VaultGuardAutofill.getHardwareDeviceId();
      if (res && res.hardwareDeviceId && typeof res.hardwareDeviceId === 'string' && res.hardwareDeviceId.length >= 16) {
        cachedDeviceId = res.hardwareDeviceId;
        if (typeof localStorage !== 'undefined') {
          try {
            localStorage.setItem(DEVICE_ID_STORAGE_KEY, res.hardwareDeviceId);
          } catch (e) {}
        }
        return cachedDeviceId;
      }
    } catch (e) {
      console.warn('[VaultGuard] Native getHardwareDeviceId note:', e.message);
    }
  }

  return getOrCreateDeviceId();
}

/**
 * Retrieves or generates the persistent, unique device identifier (UUID v4).
 * Survives application restarts and normal app lifecycle.
 * 
 * @returns {string} UUID v4
 */
export function getOrCreateDeviceId() {
  if (cachedDeviceId) {
    return cachedDeviceId;
  }

  // 1. Try reading from localStorage
  if (typeof localStorage !== 'undefined') {
    try {
      const stored = localStorage.getItem(DEVICE_ID_STORAGE_KEY);
      if (stored && typeof stored === 'string' && stored.length >= 16) {
        cachedDeviceId = stored;
        return cachedDeviceId;
      }
    } catch (e) {}
  }

  // 2. Generate fresh cryptographically secure UUID v4
  const newDeviceId = typeof crypto !== 'undefined' && crypto.randomUUID
    ? crypto.randomUUID()
    : `dev-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;

  cachedDeviceId = newDeviceId;

  if (typeof localStorage !== 'undefined') {
    try {
      localStorage.setItem(DEVICE_ID_STORAGE_KEY, newDeviceId);
    } catch (e) {}
  }

  return cachedDeviceId;
}

/**
 * Alias for getOrCreateDeviceId().
 * @returns {string}
 */
export function getDeviceId() {
  return getOrCreateDeviceId();
}

/**
 * Rotates the device identity ID to a brand-new cryptographically secure UUID v4.
 * Used when a revoked device is re-enrolled from scratch as a new trusted device.
 * 
 * @returns {string} New UUID v4
 */
export function rotateDeviceId() {
  const newDeviceId = typeof crypto !== 'undefined' && crypto.randomUUID
    ? crypto.randomUUID()
    : `dev-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;

  cachedDeviceId = newDeviceId;

  if (typeof localStorage !== 'undefined') {
    try {
      localStorage.setItem(DEVICE_ID_STORAGE_KEY, newDeviceId);
    } catch (e) {}
  }

  return cachedDeviceId;
}

// ── Web / Headless Storage for Non-Extractable WebCrypto KeyPair ──

function openIdentityDB() {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      return reject(new Error('IndexedDB is not supported in this environment'));
    }
    const req = indexedDB.open(IDENTITY_DB_NAME, 1);
    req.onupgradeneeded = (e) => {
      const db = e.target.result;
      if (!db.objectStoreNames.contains(IDENTITY_STORE)) {
        db.createObjectStore(IDENTITY_STORE, { keyPath: 'id' });
      }
    };
    req.onsuccess = (e) => resolve(e.target.result);
    req.onerror = () => reject(req.error);
  });
}

async function getStoredWebKeyPair() {
  try {
    const db = await openIdentityDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDENTITY_STORE, 'readonly');
      const req = tx.objectStore(IDENTITY_STORE).get('device_keypair');
      req.onsuccess = () => {
        db.close();
        resolve(req.result || null);
      };
      req.onerror = () => {
        db.close();
        reject(req.error);
      };
    });
  } catch (e) {
    return null;
  }
}

async function saveStoredWebKeyPair(record) {
  const db = await openIdentityDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDENTITY_STORE, 'readwrite');
    tx.objectStore(IDENTITY_STORE).put(record);
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error);
    };
    tx.onabort = () => {
      db.close();
      reject(new Error('Transaction aborted'));
    };
  });
}

async function clearStoredWebKeyPair() {
  try {
    const db = await openIdentityDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDENTITY_STORE, 'readwrite');
      tx.objectStore(IDENTITY_STORE).clear();
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error);
      };
    });
  } catch (e) {}
}

// ── Key Generation & Retrieval ──

/**
 * Gets or creates the persistent ECDSA P-256 Device Identity Keypair.
 * - On Native Android: Generated in Android Keystore (hardware-backed).
 * - On Web/Node: Generated via WebCrypto with non-extractable private key.
 * 
 * @returns {Promise<{ publicKey: string, algorithm: string, isHardwareBacked: boolean }>}
 */
export async function getOrCreateDeviceIdentityKey() {
  // 1. Native Android Keystore path
  if (isNativeAndroid()) {
    try {
      const res = await VaultGuardAutofill.getDeviceIdentityPublicKey();
      if (res && res.publicKey) {
        return {
          publicKey: res.publicKey,
          algorithm: DEVICE_KEY_ALGORITHM,
          isHardwareBacked: true,
        };
      }
    } catch (err) {
      console.warn('Native Keystore getDeviceIdentityPublicKey failed, using fallback:', err);
    }
  }

  // 2. WebCrypto path (Browser / Headless / Test)
  if (cachedWebKeyPair) {
    const spki = await crypto.subtle.exportKey('spki', cachedWebKeyPair.publicKey);
    return {
      publicKey: arrayBufferToBase64(spki),
      algorithm: DEVICE_KEY_ALGORITHM,
      isHardwareBacked: false,
    };
  }

  // Check persistent storage in IndexedDB
  const stored = await getStoredWebKeyPair();
  if (stored && stored.publicKey && stored.privateKey) {
    cachedWebKeyPair = {
      publicKey: stored.publicKey,
      privateKey: stored.privateKey,
    };
    const spki = await crypto.subtle.exportKey('spki', cachedWebKeyPair.publicKey);
    return {
      publicKey: arrayBufferToBase64(spki),
      algorithm: DEVICE_KEY_ALGORITHM,
      isHardwareBacked: false,
    };
  }

  // Generate fresh ECDSA P-256 keypair
  // SECURITY: privateKey is non-extractable (extractable: false)
  const keyPair = await crypto.subtle.generateKey(
    {
      name: 'ECDSA',
      namedCurve: 'P-256',
    },
    false, // non-extractable private key
    ['sign']
  );

  cachedWebKeyPair = keyPair;

  // Persist structured CryptoKey handles to dedicated identity DB
  try {
    const spki = await crypto.subtle.exportKey('spki', keyPair.publicKey);
    const publicKeyBase64 = arrayBufferToBase64(spki);
    await saveStoredWebKeyPair({
      id: 'device_keypair',
      publicKey: keyPair.publicKey,
      privateKey: keyPair.privateKey,
      publicKeyBase64,
      createdAt: new Date().toISOString(),
    });

    return {
      publicKey: publicKeyBase64,
      algorithm: DEVICE_KEY_ALGORITHM,
      isHardwareBacked: false,
    };
  } catch (err) {
    // In-memory fallback if IndexedDB fails
    const spki = await crypto.subtle.exportKey('spki', keyPair.publicKey);
    return {
      publicKey: arrayBufferToBase64(spki),
      algorithm: DEVICE_KEY_ALGORITHM,
      isHardwareBacked: false,
    };
  }
}

/**
 * Returns the Base64-encoded SubjectPublicKeyInfo (SPKI) device identity public key.
 * 
 * @param {'base64'|'spki'|'jwk'} [format='base64']
 * @returns {Promise<string|ArrayBuffer|object>}
 */
export async function getDeviceIdentityPublicKey(format = 'base64') {
  const info = await getOrCreateDeviceIdentityKey();

  if (format === 'base64') {
    return info.publicKey;
  }

  const spkiBuffer = base64ToArrayBuffer(info.publicKey);
  if (format === 'spki') {
    return spkiBuffer;
  }

  if (format === 'jwk') {
    const pubKey = await crypto.subtle.importKey(
      'spki',
      spkiBuffer,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['verify']
    );
    return await crypto.subtle.exportKey('jwk', pubKey);
  }

  return info.publicKey;
}

/**
 * Signs payload data using the device's persistent private key.
 * 
 * @param {string|Uint8Array|ArrayBuffer} payload - String or raw bytes to sign
 * @returns {Promise<string>} Base64-encoded digital signature
 */
export async function signDevicePayload(payload) {
  if (payload === null || payload === undefined) {
    throw new Error('Payload to sign cannot be null or undefined');
  }

  let dataToEncode = payload;
  if (typeof payload === 'object' && !(payload instanceof Uint8Array) && !(payload instanceof ArrayBuffer)) {
    dataToEncode = JSON.stringify(payload);
  }

  const payloadBytes = typeof dataToEncode === 'string'
    ? utf8Encode(dataToEncode)
    : (dataToEncode instanceof Uint8Array ? dataToEncode : new Uint8Array(dataToEncode));

  const payloadBase64 = arrayBufferToBase64(payloadBytes);

  // 1. Native Android Keystore path
  if (isNativeAndroid()) {
    try {
      const res = await VaultGuardAutofill.signDevicePayload({ payload: payloadBase64 });
      if (res && res.signature) {
        return res.signature;
      }
    } catch (err) {
      console.warn('Native Keystore signDevicePayload failed, falling back:', err);
    }
  }

  // 2. WebCrypto signing path
  await getOrCreateDeviceIdentityKey();
  if (!cachedWebKeyPair || !cachedWebKeyPair.privateKey) {
    throw new Error('Device identity private key is not available for signing');
  }

  const sigBuffer = await crypto.subtle.sign(
    {
      name: 'ECDSA',
      hash: { name: 'SHA-256' },
    },
    cachedWebKeyPair.privateKey,
    payloadBytes
  );

  return arrayBufferToBase64(sigBuffer);
}

/**
 * Converts an ASN.1 DER-encoded ECDSA signature to IEEE P1363 (raw 64-byte r || s) format.
 * Required for WebCrypto verify compatibility when signatures are generated by OpenSSL or JCA.
 * 
 * @param {Uint8Array} derBytes
 * @returns {Uint8Array} 64-byte raw (r || s)
 */
function derToP1363(derBytes) {
  if (!derBytes || derBytes[0] !== 0x30) {
    return derBytes; // already raw or unknown
  }

  let offset = 2; // skip 0x30 and length
  if (derBytes[1] & 0x80) {
    offset += (derBytes[1] & 0x7f);
  }

  // Parse R
  if (derBytes[offset] !== 0x02) return derBytes;
  offset++;
  let rLen = derBytes[offset++];
  let rStart = offset;
  offset += rLen;

  // Parse S
  if (derBytes[offset] !== 0x02) return derBytes;
  offset++;
  let sLen = derBytes[offset++];
  let sStart = offset;

  // Strip leading zero padding if 33 bytes
  let rBytes = derBytes.subarray(rStart, rStart + rLen);
  while (rBytes.length > 32 && rBytes[0] === 0x00) {
    rBytes = rBytes.subarray(1);
  }

  let sBytes = derBytes.subarray(sStart, sStart + sLen);
  while (sBytes.length > 32 && sBytes[0] === 0x00) {
    sBytes = sBytes.subarray(1);
  }

  const p1363 = new Uint8Array(64);
  p1363.set(rBytes, 32 - rBytes.length);
  p1363.set(sBytes, 64 - sBytes.length);
  return p1363;
}

/**
 * Verifies a digital signature against an ECDSA P-256 public key.
 * Supports both IEEE P1363 format and ASN.1 DER format.
 * 
 * @param {string|CryptoKey|ArrayBuffer|Uint8Array} publicKey - Base64 SPKI, CryptoKey, or SPKI buffer
 * @param {string|Uint8Array|ArrayBuffer} payload - Original signed payload
 * @param {string|Uint8Array|ArrayBuffer} signature - Digital signature (Base64 or bytes)
 * @returns {Promise<boolean>} True if signature is cryptographically valid
 */
export async function verifyDeviceSignature(publicKey, payload, signature) {
  try {
    if (!publicKey || !payload || !signature) {
      return false;
    }

    let dataToEncode = payload;
    if (typeof payload === 'object' && !(payload instanceof Uint8Array) && !(payload instanceof ArrayBuffer)) {
      dataToEncode = JSON.stringify(payload);
    }

    const payloadBytes = typeof dataToEncode === 'string'
      ? utf8Encode(dataToEncode)
      : (dataToEncode instanceof Uint8Array ? dataToEncode : new Uint8Array(dataToEncode));

    const rawSigBytes = typeof signature === 'string'
      ? base64ToUint8Array(signature)
      : (signature instanceof Uint8Array ? signature : new Uint8Array(signature));

    // Normalize signature to IEEE P1363 64-byte format if DER encoded
    const normalizedSigBytes = rawSigBytes.length !== 64 && rawSigBytes[0] === 0x30
      ? derToP1363(rawSigBytes)
      : rawSigBytes;

    let cryptoKey = publicKey;
    if (!(publicKey instanceof CryptoKey)) {
      const spkiBuffer = typeof publicKey === 'string'
        ? base64ToArrayBuffer(publicKey)
        : (publicKey instanceof Uint8Array ? publicKey.buffer : publicKey);

      cryptoKey = await crypto.subtle.importKey(
        'spki',
        spkiBuffer,
        {
          name: 'ECDSA',
          namedCurve: 'P-256',
        },
        false,
        ['verify']
      );
    }

    return await crypto.subtle.verify(
      {
        name: 'ECDSA',
        hash: { name: 'SHA-256' },
      },
      cryptoKey,
      normalizedSigBytes,
      payloadBytes
    );
  } catch (err) {
    return false;
  }
}

/**
 * Retrieves comprehensive device identity metadata.
 * 
 * @returns {Promise<{
 *   deviceId: string,
 *   algorithm: string,
 *   publicKey: string,
 *   platform: 'android'|'web',
 *   isHardwareBacked: boolean,
 *   createdAt: string
 * }>}
 */
export async function getDeviceIdentityInfo() {
  const deviceId = getOrCreateDeviceId();
  const keyInfo = await getOrCreateDeviceIdentityKey();

  return {
    deviceId,
    algorithm: DEVICE_KEY_ALGORITHM,
    publicKey: keyInfo.publicKey,
    platform: isNativeAndroid() ? 'android' : 'web',
    isHardwareBacked: keyInfo.isHardwareBacked,
    createdAt: new Date().toISOString(),
  };
}

/**
 * Checks whether device identity key has been generated and exists.
 * @returns {Promise<boolean>}
 */
export async function hasDeviceIdentityKey() {
  if (isNativeAndroid()) {
    try {
      const res = await VaultGuardAutofill.hasDeviceIdentityKey();
      return Boolean(res && res.exists);
    } catch (e) {
      return false;
    }
  }

  if (cachedWebKeyPair) {
    return true;
  }

  const stored = await getStoredWebKeyPair();
  return Boolean(stored && stored.publicKey && stored.privateKey);
}

/**
 * Resets and deletes the persistent device identity key and device ID.
 * Used during device unenrollment or explicit reset.
 * 
 * @returns {Promise<void>}
 */
export async function resetDeviceIdentity() {
  if (isNativeAndroid()) {
    try {
      await VaultGuardAutofill.deleteDeviceIdentityKey();
    } catch (e) {}
  }

  await clearStoredWebKeyPair();
  cachedWebKeyPair = null;
  cachedDeviceId = null;

  if (typeof localStorage !== 'undefined') {
    try {
      localStorage.removeItem(DEVICE_ID_STORAGE_KEY);
    } catch (e) {}
  }
}
