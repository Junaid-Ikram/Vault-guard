/**
 * VaultGuard — Device Trust, Authenticated Pairing & Key Rotation (device-trust.js)
 * 
 * Implements:
 * 1. Authenticated Device Pairing Protocol with Transcript Binding (X25519/ECDH P-256 + HKDF).
 * 2. Pairing Request Lifecycles & 10-Minute TTL Enforcement.
 * 3. Enrolled Device Listing & Device Revocation.
 * 4. VEK Rotation on Revocation (Re-encrypts all entries under VEK v2, updates cloud).
 * 5. Zero-Knowledge Cloud Account Recovery via Recovery Key (Master Password + Recovery Key).
 */

import {
  getFirebaseDb,
  getFirebaseAuth,
  isFirebaseConfigured,
} from './firebase-config.js';

import {
  getDeviceId,
  getDeviceIdentityPublicKey,
  signDevicePayload,
  verifyDeviceSignature,
  rotateDeviceId,
} from '../crypto/device-identity.js';

import {
  generateEphemeralECDHKeyPair,
  exportECDHPublicKey,
  importECDHPublicKey,
  buildPairingTranscript,
  derivePairingKey,
  wrapVEKForPairing,
  unwrapVEKFromPairing,
} from '../crypto/ecdh.js';

import {
  generateSalt,
  deriveKEK,
} from '../crypto/kdf.js';

import {
  generateVEK,
  wrapVEK,
  unwrapVEK,
} from '../crypto/key-wrap.js';

import {
  parseRecoveryKey,
  arrayBufferToBase64,
  base64ToArrayBuffer,
} from '../crypto/encoding.js';

import {
  encryptEntry,
  decryptEntry,
} from '../crypto/encryption.js';

import { drainSyncQueue } from './sync-engine.js';
import { enqueueSyncOperation } from '../db/sync-queue.js';
import { checkDeviceEnrollmentLimit } from './subscription.js';

import {
  getVaultMeta,
  setVaultMeta,
  getAllEntries,
  saveEntryAtomic,
} from '../db/database.js';

import {
  getActiveVEK,
  isVaultUnlocked,
} from './vault.js';

import {
  doc,
  setDoc,
  getDoc,
  collection,
  getDocs,
  onSnapshot,
  query,
  where,
} from 'firebase/firestore';

export const PAIRING_TTL_MS = 10 * 60 * 1000; // 10 minutes

// ── Recovery Key Rate Limiter (Max 3 failed attempts per 15 min) ──
export const RECOVERY_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;
export const MAX_RECOVERY_ATTEMPTS = 3;
let failedRecoveryAttempts = [];

export function checkRecoveryRateLimit() {
  const now = Date.now();
  failedRecoveryAttempts = failedRecoveryAttempts.filter(t => now - t < RECOVERY_RATE_LIMIT_WINDOW_MS);
  if (failedRecoveryAttempts.length >= MAX_RECOVERY_ATTEMPTS) {
    const oldest = failedRecoveryAttempts[0];
    const waitMinutes = Math.max(1, Math.ceil((oldest + RECOVERY_RATE_LIMIT_WINDOW_MS - now) / 60000));
    const err = new Error(`Too many failed recovery attempts. Locked for security. Please try again in ${waitMinutes} minute(s).`);
    err.code = 'RECOVERY_RATE_LIMITED';
    throw err;
  }
}

export function recordFailedRecoveryAttempt() {
  failedRecoveryAttempts.push(Date.now());
}

export function resetRecoveryAttempts() {
  failedRecoveryAttempts = [];
}

// ── 1. Pairing Request Creation (Device B - Requestor) ──

/**
 * Initiates a device pairing request on a new or untrusted device.
 * Generates an ephemeral ECDH keypair and signs the request using the device identity key.
 * 
 * @param {object} params
 * @param {string} params.vaultId
 * @param {string} [params.deviceName='Android Device']
 * @returns {Promise<{
 *   requestId: string,
 *   ephemeralKeyPair: CryptoKeyPair,
 *   ephemeralPublicKey: string,
 *   expiresAt: string
 * }>}
 */
export async function requestDevicePairing({ vaultId, deviceName = 'Android Device' }) {
  if (!vaultId) {
    throw new Error('vaultId is required to request device pairing');
  }

  const db = getFirebaseDb();
  if (!db) {
    throw new Error('Firestore is not initialized');
  }

  const deviceId = await getDeviceId();
  const identityPublicKey = await getDeviceIdentityPublicKey('base64');

  // 1. Generate single-use ephemeral ECDH keypair
  const ephemeralKeyPair = await generateEphemeralECDHKeyPair();
  const ephemeralPublicKey = await exportECDHPublicKey(ephemeralKeyPair.publicKey);

  const requestId = typeof crypto !== 'undefined' && crypto.randomUUID
    ? crypto.randomUUID()
    : `req-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;

  const now = Date.now();
  const requestedAt = new Date(now).toISOString();
  const expiresAt = new Date(now + PAIRING_TTL_MS).toISOString();

  // 2. Sign pairing request payload with persistent device identity key
  const payloadToSign = {
    requestId,
    vaultId,
    deviceId,
    deviceName,
    ephemeralPublicKey,
    requestedAt,
    expiresAt,
  };

  const deviceSignature = await signDevicePayload(payloadToSign);

  const requestDoc = {
    ...payloadToSign,
    devicePublicKey: identityPublicKey,
    deviceSignature,
    status: 'pending',
  };

  // 3. Write pending request to Firestore
  const reqRef = doc(db, 'vaults', vaultId, 'pendingDevices', requestId);
  await setDoc(reqRef, requestDoc);

  return {
    requestId,
    ephemeralKeyPair,
    ephemeralPublicKey,
    expiresAt,
  };
}

/**
 * Waits for approval of a pairing request via real-time Firestore listener.
 * Upon approval, derives pairing key, unwraps VEK, and cleans up ephemeral session keys.
 * 
 * @param {object} params
 * @param {string} params.vaultId
 * @param {string} params.requestId
 * @param {CryptoKeyPair} params.ephemeralKeyPair
 * @param {number} [params.timeoutMs=600000]
 * @returns {Promise<{ vek: CryptoKey, vekVersion: number }>}
 */
export async function waitForPairingApproval({
  vaultId,
  requestId,
  ephemeralKeyPair,
  timeoutMs = PAIRING_TTL_MS,
}) {
  const db = getFirebaseDb();
  if (!db) throw new Error('Firestore is not initialized');

  const localDeviceId = await getDeviceId();
  const localEphemeralPub = await exportECDHPublicKey(ephemeralKeyPair.publicKey);
  const docRef = doc(db, 'vaults', vaultId, 'pendingDevices', requestId);

  return new Promise((resolve, reject) => {
    let timer = null;
    let unsubscribe = null;

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      if (unsubscribe) unsubscribe();
    };

    timer = setTimeout(() => {
      cleanup();
      reject(new Error('Pairing request timed out after 10 minutes'));
    }, timeoutMs);

    unsubscribe = onSnapshot(docRef, async (snapshot) => {
      if (!snapshot.exists()) return;

      const data = snapshot.data();

      // Check for expiration
      if (Date.now() > new Date(data.expiresAt).getTime()) {
        cleanup();
        return reject(new Error('Pairing request has expired'));
      }

      if (data.status === 'denied') {
        cleanup();
        return reject(new Error('Pairing request was denied by the approving device'));
      }

      if (data.status === 'approved') {
        cleanup();

        try {
          // 1. Import Approver's ephemeral public key
          const approverPublicKey = await importECDHPublicKey(data.ephemeralPublicKeyA);

          // 2. Re-create canonical session transcript string
          const transcriptString = buildPairingTranscript({
            vaultId,
            requestId,
            deviceAId: data.approvedByDeviceId,
            deviceBId: localDeviceId,
            publicKeyA_Base64: data.ephemeralPublicKeyA,
            publicKeyB_Base64: localEphemeralPub,
            protocolVersion: '1',
          });

          // 3. Derive identical AES-GCM pairing key via HKDF
          const pairingKey = await derivePairingKey({
            localPrivateKey: ephemeralKeyPair.privateKey,
            remotePublicKey: approverPublicKey,
            transcriptString,
          });

          // 4. Unwrap VEK payload and verify AAD
          const { vek } = await unwrapVEKFromPairing({
            wrappedPayload: data.wrappedVEKPayload,
            iv: data.wrappedVEKIV,
            pairingKey,
            vaultId,
            requestId,
            vekVersion: data.vekVersion || 1,
          });

          resolve({
            vek,
            vekVersion: data.vekVersion || 1,
          });
        } catch (unwrapErr) {
          reject(new Error(`Pairing key derivation failed: ${unwrapErr.message}`));
        }
      }
    }, (err) => {
      cleanup();
      reject(err);
    });
  });
}

// ── 2. Pairing Request Approval (Device A - Approver) ──

/**
 * Approves a pending pairing request on an already-enrolled, trusted device.
 * Cryptographically binds session transcript, wraps VEK, and registers peer device.
 * 
 * @param {object} params
 * @param {string} params.vaultId
 * @param {string} params.requestId
 * @param {CryptoKey} [params.activeVEK] - In-memory VEK
 * @returns {Promise<{ approved: boolean, deviceId: string }>}
 */
export async function approvePairingRequest({
  vaultId,
  requestId,
  activeVEK = null,
}) {
  if (!vaultId || !requestId) {
    throw new Error('vaultId and requestId are required to approve pairing');
  }

  const db = getFirebaseDb();
  const auth = getFirebaseAuth();
  if (!db || !auth || !auth.currentUser) {
    throw new Error('Authenticated cloud session required');
  }

  const vek = activeVEK || getActiveVEK();
  if (!vek) {
    throw new Error('Vault must be unlocked on approving device to transfer VEK');
  }

  // 1. Fetch pending request document
  const reqRef = doc(db, 'vaults', vaultId, 'pendingDevices', requestId);
  const snap = await getDoc(reqRef);
  if (!snap.exists()) {
    throw new Error('Pairing request does not exist');
  }

  const requestData = snap.data();

  // 2. Validate TTL
  if (Date.now() > new Date(requestData.expiresAt).getTime()) {
    await setDoc(reqRef, { status: 'expired' }, { merge: true });
    throw new Error('Pairing request has expired (>10 minutes)');
  }

  // 3. Cryptographically verify requestor's device signature
  const signaturePayload = {
    requestId: requestData.requestId,
    vaultId: requestData.vaultId,
    deviceId: requestData.deviceId,
    deviceName: requestData.deviceName,
    ephemeralPublicKey: requestData.ephemeralPublicKey,
    requestedAt: requestData.requestedAt,
    expiresAt: requestData.expiresAt,
  };

  const isSigValid = await verifyDeviceSignature(
    requestData.devicePublicKey,
    signaturePayload,
    requestData.deviceSignature
  );

  if (!isSigValid) {
    throw new Error('Cryptographic signature verification failed for pairing request');
  }

  const approverDeviceId = await getDeviceId();
  const approverIdentityPublicKey = await getDeviceIdentityPublicKey('base64');

  // 4. Generate Approver's ephemeral ECDH keypair
  const approverEphemeralKeyPair = await generateEphemeralECDHKeyPair();
  const approverEphemeralPub = await exportECDHPublicKey(approverEphemeralKeyPair.publicKey);

  // 5. Import Requestor's ephemeral public key
  const requestorEphemeralPub = await importECDHPublicKey(requestData.ephemeralPublicKey);

  // 6. Build canonical pairing transcript string
  const transcriptString = buildPairingTranscript({
    vaultId,
    requestId,
    deviceAId: approverDeviceId,
    deviceBId: requestData.deviceId,
    publicKeyA_Base64: approverEphemeralPub,
    publicKeyB_Base64: requestData.ephemeralPublicKey,
    protocolVersion: '1',
  });

  // 7. Derive pairing key via HKDF
  const pairingKey = await derivePairingKey({
    localPrivateKey: approverEphemeralKeyPair.privateKey,
    remotePublicKey: requestorEphemeralPub,
    transcriptString,
  });

  const vaultMeta = await getVaultMeta();
  const vekVersion = vaultMeta?.vekVersion || 1;

  // 8. Wrap VEK with AES-256-GCM and canonical AAD
  const wrappedVEK = await wrapVEKForPairing({
    vek,
    pairingKey,
    vaultId,
    requestId,
    vekVersion,
  });

  // 9. Sign approval payload with Approver's persistent identity key
  const approvalPayload = {
    requestId,
    approvedByDeviceId: approverDeviceId,
    approvedAt: new Date().toISOString(),
  };
  const approverSignature = await signDevicePayload(approvalPayload);

  // 10. Enroll new device document into Firestore devices subcollection (enforcing subscription limits)
  const limitCheck = await checkDeviceEnrollmentLimit(vaultId, auth.currentUser.uid);
  if (!limitCheck.allowed) {
    throw new Error(`Device limit reached (${limitCheck.currentCount}/${limitCheck.maxAllowed}). Upgrade to VaultGuard Pro to pair more devices.`);
  }

  const compositeDeviceId = `${auth.currentUser.uid}_${requestData.deviceId}`;
  const deviceDocRef = doc(db, 'vaults', vaultId, 'devices', compositeDeviceId);
  await setDoc(deviceDocRef, {
    deviceId: requestData.deviceId,
    userId: auth.currentUser.uid,
    deviceName: requestData.deviceName || 'Android Device',
    devicePublicKey: requestData.devicePublicKey,
    enrolledAt: new Date().toISOString(),
    enrolledByDeviceId: approverDeviceId,
    isRevoked: false,
    revokedAt: null,
    acknowledgedVekVersion: vekVersion,
  });

  // 11. Update pending request with approval and wrapped payload
  await setDoc(reqRef, {
    status: 'approved',
    ephemeralPublicKeyA: approverEphemeralPub,
    wrappedVEKPayload: wrappedVEK.wrappedPayload,
    wrappedVEKIV: wrappedVEK.iv,
    vekVersion: vekVersion,
    approvedByDeviceId: approverDeviceId,
    approvedAt: new Date().toISOString(),
    approverSignature,
    approverIdentityPublicKey,
  }, { merge: true });

  return {
    approved: true,
    deviceId: requestData.deviceId,
  };
}

/**
 * Denies a pending pairing request.
 * 
 * @param {string} vaultId 
 * @param {string} requestId 
 * @returns {Promise<void>}
 */
export async function denyPairingRequest(vaultId, requestId) {
  const db = getFirebaseDb();
  if (!db) throw new Error('Firestore is not initialized');

  const reqRef = doc(db, 'vaults', vaultId, 'pendingDevices', requestId);
  await setDoc(reqRef, {
    status: 'denied',
    deniedAt: new Date().toISOString(),
  }, { merge: true });
}

// ── 3. Device Revocation & Key Lifecycle (VEK Rotation) ──

/**
 * Revokes a device and rotates the active Vault Encryption Key (VEK).
 * Implements the strict 3-stage security sequence:
 * 1. Revoke Device B: Server immediately marks B = REVOKED and deletes its key envelope.
 * 2. Rotate VEK: Generates VEK v2 and re-encrypts all local vault entries under VEK v2.
 * 3. Create new envelopes for remaining devices: Updates Device A envelope and root cloud vault.
 * 
 * Cryptographically authorized via Device A's persistent identity signature.
 * 
 * @param {object} params
 * @param {string} params.vaultId
 * @param {string} params.targetDeviceId
 * @param {string} params.masterPassword - Required to re-wrap VEK with password KEK
 * @returns {Promise<{ newVekVersion: number, reEncryptedCount: number }>}
 */
export async function revokeDeviceAndRotateVEK({
  vaultId,
  targetDeviceId,
  masterPassword,
}) {
  if (!vaultId || !targetDeviceId) {
    throw new Error('vaultId and targetDeviceId are required for revocation');
  }
  if (!masterPassword) {
    throw new Error('masterPassword is required to rotate the vault encryption key');
  }

  const db = getFirebaseDb();
  const auth = getFirebaseAuth();
  if (!db || !auth || !auth.currentUser) {
    throw new Error('Authenticated session required for device revocation');
  }

  const currentVek = getActiveVEK();
  if (!currentVek) {
    throw new Error('Vault must be unlocked to rotate keys');
  }

  const currentDeviceId = await getDeviceId();

  // Self-revocation prevention
  if (currentDeviceId === targetDeviceId) {
    throw new Error('Cannot revoke the active device currently in use. Use Disconnect Cloud Account instead.');
  }

  // Initiator authorization check: revoked devices cannot revoke other devices
  const initiatorComposite = `${auth.currentUser.uid}_${currentDeviceId}`;
  const initiatorSnap = await getDoc(doc(db, 'vaults', vaultId, 'devices', initiatorComposite)).catch(() => null);
  if (initiatorSnap && initiatorSnap.exists() && initiatorSnap.data()?.isRevoked === true) {
    throw new Error('Unauthorized: This device is revoked and cannot manage or revoke other devices.');
  }

  // Target device check: cannot revoke the primary owner device
  const targetComposite = `${auth.currentUser.uid}_${targetDeviceId}`;
  const targetSnap = await getDoc(doc(db, 'vaults', vaultId, 'devices', targetComposite)).catch(() => null);
  if (targetSnap && targetSnap.exists() && (targetSnap.data()?.enrolledByDeviceId === 'primary' || targetSnap.data()?.isPrimary === true)) {
    throw new Error('Cannot revoke primary vault device. Use account settings to manage primary access.');
  }

  const identityPublicKey = await getDeviceIdentityPublicKey('base64');
  const now = new Date().toISOString();

  const meta = await getVaultMeta();
  const oldVekVersion = meta?.vekVersion || 1;
  const newVekVersion = oldVekVersion + 1;

  // 0. Cryptographic Manifest & Identity Signature
  // Authenticates that an active, authorized device initiated rotation
  const rotationManifest = {
    action: 'revoke_device_and_rotate_vek',
    vaultId,
    initiatorDeviceId: currentDeviceId,
    targetDeviceId,
    oldVekVersion,
    newVekVersion,
    timestamp: now,
  };
  const rotationSignature = await signDevicePayload(rotationManifest);

  // ── ACTION 1: Revoke Device B ──
  // Immediately prevent B from making future cloud requests & wipe its envelope
  const compositeDeviceId = `${auth.currentUser.uid}_${targetDeviceId}`;
  const deviceDocRef = doc(db, 'vaults', vaultId, 'devices', compositeDeviceId);
  await setDoc(deviceDocRef, {
    isRevoked: true,
    revokedAt: now,
    revokedByDeviceId: currentDeviceId,
    revocationSignature: rotationSignature,
    wrappedVEK: null,
    deviceSalt: null,
  }, { merge: true });

  // Update user doc active device list if target was enrolled
  try {
    const userDocRef = doc(db, 'users', auth.currentUser.uid);
    const userSnap = await getDoc(userDocRef);
    if (userSnap.exists()) {
      const uData = userSnap.data();
      const enrolled = Array.isArray(uData.enrolledDeviceIds)
        ? uData.enrolledDeviceIds.filter(id => id !== targetDeviceId)
        : [];
      await setDoc(userDocRef, {
        enrolledDeviceIds: enrolled,
        deviceCount: Math.max(1, enrolled.length),
        updatedAt: now,
      }, { merge: true });
    }
  } catch (e) {}

  // ── ACTION 2: Rotate VEK ──
  // Generate brand new VEK v2 and re-encrypt all vault entries
  const newVek = await generateVEK();

  // Re-wrap new VEK with Password KEK for initiator device (Device A)
  const newSalt = generateSalt();
  const newKEK = await deriveKEK(masterPassword, newSalt);
  const newEncryptedVEK = await wrapVEK(newVek, newKEK);

  // Also regenerate a fresh Recovery Key wrapped around newVek so any leaked old recovery key is severed
  const { regenerateRecoveryKey } = await import('../crypto/key-manager.js');
  const {
    newRecoveryKey,
    newRecoverySalt,
    newEncryptedVEK_recovery,
  } = await regenerateRecoveryKey(newVek);

  // Preserve previous envelope for local entry healing history, then update local vault_meta
  if (!Array.isArray(meta.envelopes)) meta.envelopes = [];
  if (meta.salt && meta.encryptedVEK) {
    meta.envelopes.push({ salt: meta.salt, encryptedVEK: meta.encryptedVEK, timestamp: Date.now() });
    if (meta.envelopes.length > 5) meta.envelopes.shift();
  }
  meta.salt = newSalt;
  meta.encryptedVEK = newEncryptedVEK;
  meta.recoverySalt = newRecoverySalt;
  meta.encryptedVEK_recovery = newEncryptedVEK_recovery;
  meta.vekVersion = newVekVersion;
  meta.updatedAt = Date.now();
  await setVaultMeta(meta);

  // Re-set active unlocked state with new VEK
  const { setVaultUnlockedState } = await import('./vault.js');
  await setVaultUnlockedState(newVek, masterPassword);

  const newSaltB64 = arrayBufferToBase64(newSalt);
  const newWrappedB64 = arrayBufferToBase64(newEncryptedVEK);
  const newRecSaltB64 = arrayBufferToBase64(newRecoverySalt);
  const newRecWrappedB64 = arrayBufferToBase64(newEncryptedVEK_recovery);

  // ── ACTION 3: Create New Envelopes for Remaining Devices ──
  // Update Device A's envelope subcollection record
  const initiatorCompositeId = `${auth.currentUser.uid}_${currentDeviceId}`;
  const initiatorDeviceRef = doc(db, 'vaults', vaultId, 'devices', initiatorCompositeId);
  await setDoc(initiatorDeviceRef, {
    deviceId: currentDeviceId,
    userId: auth.currentUser.uid,
    devicePublicKey: identityPublicKey,
    wrappedVEK: newWrappedB64,
    deviceSalt: newSaltB64,
    acknowledgedVekVersion: newVekVersion,
    isRevoked: false,
    updatedAt: now,
  }, { merge: true });

  // Propagate rotated envelope to any other active, non-revoked trusted devices
  try {
    const devicesCol = collection(db, 'vaults', vaultId, 'devices');
    const allDevSnaps = await getDocs(devicesCol);
    for (const dSnap of allDevSnaps.docs) {
      const dData = dSnap.data() || {};
      if (!dData.isRevoked && dData.deviceId && dData.deviceId !== currentDeviceId && dData.deviceId !== targetDeviceId) {
        await setDoc(doc(db, 'vaults', vaultId, 'devices', dSnap.id), {
          wrappedVEK: newWrappedB64,
          deviceSalt: newSaltB64,
          pendingVekVersion: newVekVersion,
          updatedAt: now,
        }, { merge: true }).catch(() => {});
      }
    }
  } catch (e) {}

  // Update Root Vault document and User document with new master & recovery envelopes
  const vaultDocRef = doc(db, 'vaults', vaultId);
  await setDoc(vaultDocRef, {
    encryptedVEK: newWrappedB64,
    salt: newSaltB64,
    masterSalt: newSaltB64,
    masterWrappedVEK: newWrappedB64,
    recoverySalt: newRecSaltB64,
    recoveryWrappedVEK: newRecWrappedB64,
    recoveryVersion: newVekVersion,
    vekVersion: newVekVersion,
    lastRotatedAt: now,
    lastRotatedByDeviceId: currentDeviceId,
    rotationSignature,
    rotationManifest,
  }, { merge: true });

  try {
    await setDoc(doc(db, 'users', auth.currentUser.uid), {
      masterSalt: newSaltB64,
      masterWrappedVEK: newWrappedB64,
      recoverySalt: newRecSaltB64,
      recoveryWrappedVEK: newRecWrappedB64,
      updatedAt: now,
    }, { merge: true });
  } catch (e) {}

  // Re-encrypt all local entries under the new VEK
  const allEntries = await getAllEntries();
  let reEncryptedCount = 0;

  for (const entry of allEntries) {
    if (entry.isDeleted) continue;

    try {
      // Decrypt with current active VEK
      const decrypted = await decryptEntry(entry.ciphertext, entry.iv, currentVek, entry.id, entry.type);

      // Re-encrypt with new VEK
      const { iv: newIv, ciphertext: newCiphertext } = await encryptEntry(
        decrypted,
        newVek,
        entry.id,
        entry.type
      );

      entry.iv = newIv;
      entry.ciphertext = newCiphertext;
      entry.vekVersion = newVekVersion;
      entry.syncVersion = (entry.syncVersion || 1) + 1;
      entry.updatedAt = Date.now();

      // Save atomically and enqueue to sync_queue
      await saveEntryAtomic(entry, { operation: 'update' });
      reEncryptedCount++;
    } catch (err) {
      console.error(`Failed to re-encrypt entry ${entry.id} during VEK rotation:`, err);
    }
  }

  // Drain sync queue to upload re-encrypted records to Firestore
  drainSyncQueue().catch(() => {});

  // Record immutable security audit event
  try {
    const eventsCol = collection(db, 'vaults', vaultId, 'events');
    await setDoc(doc(eventsCol), {
      event: 'device_revoked_and_vek_rotated',
      initiatorDeviceId: currentDeviceId,
      revokedDeviceId: targetDeviceId,
      oldVekVersion,
      newVekVersion,
      timestamp: now,
      rotationSignature,
    });
  } catch (e) {}

  return {
    newVekVersion,
    reEncryptedCount,
    newRecoveryKey,
  };
}

// ── 4. Enrolled Devices Query ──

/**
 * Retrieves all enrolled devices for a vault.
 * 
 * @param {string} vaultId 
 * @returns {Promise<Array<object>>}
 */
export async function getEnrolledDevices(vaultId) {
  const auth = getFirebaseAuth();
  const user = auth?.currentUser;
  const effectiveVaultId = user?.uid || vaultId;
  if (!effectiveVaultId) return [];

  const db = getFirebaseDb();
  if (!db) return [];

  const devicesColRef = collection(db, 'vaults', effectiveVaultId, 'devices');
  let snap = null;
  try {
    snap = await getDocs(devicesColRef);
  } catch (err) {
    console.warn('[DeviceTrust] Query devices direct failed, trying query:', err.message);
    try {
      if (user?.uid) {
        const q = query(devicesColRef, where('userId', '==', user.uid));
        snap = await getDocs(q);
      }
    } catch (directErr) {
      console.warn('[DeviceTrust] All devices queries failed:', directErr.message);
    }
  }

  const devices = snap && snap.docs ? snap.docs.map((d) => d.data()) : [];

  // Cross-reference with /users/{userId} document's enrolledDeviceIds array
  if (user?.uid) {
    try {
      const userSnap = await getDoc(doc(db, 'users', user.uid));
      if (userSnap.exists()) {
        const udata = userSnap.data() || {};
        const enrolledIds = Array.isArray(udata.enrolledDeviceIds)
          ? udata.enrolledDeviceIds
          : (udata.primaryDeviceId ? [udata.primaryDeviceId] : []);
        const existingDeviceIds = new Set(devices.map((d) => d.deviceId));
        for (const enrolledId of enrolledIds) {
          if (!existingDeviceIds.has(enrolledId)) {
            devices.push({
              deviceId: enrolledId,
              userId: user.uid,
              deviceName: enrolledId === udata.primaryDeviceId ? 'Primary Device' : 'Android Device',
              enrolledAt: udata.updatedAt || udata.createdAt || new Date().toISOString(),
              enrolledByDeviceId: enrolledId === udata.primaryDeviceId ? 'primary' : 'cloud-login-auth',
              isRevoked: false,
              isPrimary: enrolledId === udata.primaryDeviceId,
            });
            existingDeviceIds.add(enrolledId);
          }
        }
      }
    } catch (uErr) {
      console.warn('[DeviceTrust] Cross-reference enrolled devices note:', uErr.message);
    }
  }

  try {
    const { setEnrolledDeviceCount } = await import('./sync-engine.js');
    const activeCount = devices.filter((d) => !d.isRevoked).length;
    setEnrolledDeviceCount(activeCount || 1);
  } catch (e) {}

  return devices;
}

// ── 5. Cloud Account Recovery via Recovery Key (Zero-Knowledge) ──

/**
 * Configures cloud recovery fields on the Firestore vault document.
 * Wraps VEK with Recovery Key KEK (PBKDF2-SHA256 600,000 + AES-KW).
 * Invariant: The recovery key itself is NEVER sent to the cloud.
 * 
 * @param {object} params
 * @param {string} params.vaultId
 * @param {string} params.recoveryKey
 * @param {CryptoKey} [params.activeVEK]
 * @returns {Promise<void>}
 */
export async function setupVaultCloudRecovery({
  vaultId,
  recoveryKey,
  activeVEK = null,
}) {
  if (!vaultId || !recoveryKey) {
    throw new Error('vaultId and recoveryKey are required for cloud recovery setup');
  }

  const db = getFirebaseDb();
  if (!db) throw new Error('Firestore is not initialized');

  const vek = activeVEK || getActiveVEK();
  if (!vek) throw new Error('Vault must be unlocked to configure cloud recovery');

  const normalizedKey = parseRecoveryKey(recoveryKey);
  const recoverySalt = generateSalt();
  const recoveryKEK = await deriveKEK(normalizedKey, recoverySalt);
  const recoveryWrappedVEK = await wrapVEK(vek, recoveryKEK);

  const vaultDocRef = doc(db, 'vaults', vaultId);
  await setDoc(vaultDocRef, {
    recoverySalt: arrayBufferToBase64(recoverySalt),
    recoveryWrappedVEK: arrayBufferToBase64(recoveryWrappedVEK),
    recoveryVersion: 1,
    recoveryUpdatedAt: new Date().toISOString(),
  }, { merge: true });
}

/**
 * Recovers a vault on a new device using Master Password and Recovery Key.
 * Flow (Zero Devices Available):
 * 1. Downloads recoverySalt and recoveryWrappedVEK from Firestore.
 * 2. Unwraps VEK using Recovery Key KEK.
 * 3. Derives local KEK from Master Password + fresh local salt.
 * 4. Wraps VEK for local IndexedDB storage.
 * 5. Enrolls new device as trusted in Firestore devices subcollection.
 * 
 * @param {object} params
 * @param {string} params.vaultId
 * @param {string} params.masterPassword
 * @param {string} params.recoveryKey
 * @param {string} [params.deviceName='Recovered Device']
 * @returns {Promise<{ vek: CryptoKey, deviceId: string }>}
 */
export async function recoverVaultFromCloud({
  vaultId,
  masterPassword,
  recoveryKey,
  deviceName = 'Recovered Device',
}) {
  if (!vaultId || !masterPassword || !recoveryKey) {
    throw new Error('vaultId, masterPassword, and recoveryKey are required for cloud recovery');
  }

  const db = getFirebaseDb();
  const auth = getFirebaseAuth();
  if (!db || !auth || !auth.currentUser) {
    throw new Error('Authenticated cloud session required for recovery');
  }

  // 1. Fetch vault doc from Firestore
  const vaultDocRef = doc(db, 'vaults', vaultId);
  const vaultSnap = await getDoc(vaultDocRef);
  if (!vaultSnap.exists()) {
    throw new Error('Cloud vault not found');
  }

  const vaultData = vaultSnap.data();
  if (!vaultData.recoverySalt || !vaultData.recoveryWrappedVEK) {
    throw new Error('No cloud recovery data configured for this vault');
  }

  // 2. Check rate limit before expensive derivation
  checkRecoveryRateLimit();

  // Derive Recovery KEK and unwrap VEK
  const normalizedKey = parseRecoveryKey(recoveryKey);
  const recoverySaltBytes = new Uint8Array(base64ToArrayBuffer(vaultData.recoverySalt));
  const recoveryWrappedBytes = base64ToArrayBuffer(vaultData.recoveryWrappedVEK);

  const recoveryKEK = await deriveKEK(normalizedKey, recoverySaltBytes);
  let vek;
  try {
    vek = await unwrapVEK(recoveryWrappedBytes, recoveryKEK);
    resetRecoveryAttempts();
  } catch (e) {
    recordFailedRecoveryAttempt();
    throw new Error('Invalid recovery key: unable to unwrap vault encryption key');
  }

  // 3. Derive local KEK from Master Password and wrap VEK for local storage
  const localSalt = generateSalt();
  const localKEK = await deriveKEK(masterPassword, localSalt);
  const encryptedVEK = await wrapVEK(vek, localKEK);

  let deviceId = await getDeviceId();
  let compositeDeviceId = `${auth.currentUser.uid}_${deviceId}`;
  let deviceDocRef = doc(db, 'vaults', vaultId, 'devices', compositeDeviceId);

  try {
    const existingDevSnap = await getDoc(deviceDocRef);
    if (existingDevSnap.exists() && existingDevSnap.data()?.isRevoked === true) {
      // Re-enroll as fresh trusted device with new identity
      deviceId = rotateDeviceId();
      compositeDeviceId = `${auth.currentUser.uid}_${deviceId}`;
      deviceDocRef = doc(db, 'vaults', vaultId, 'devices', compositeDeviceId);
    }
  } catch (e) {}

  const identityPublicKey = await getDeviceIdentityPublicKey('base64');
  const vekVersion = vaultData.vekVersion || 1;

  // 4. Save local vault_meta (preserving any existing user settings)
  const existingLocalMeta = await getVaultMeta().catch(() => null);
  await setVaultMeta({
    ...(existingLocalMeta || {}),
    id: 'master',
    vaultId,
    deviceId,
    salt: localSalt,
    encryptedVEK,
    recoverySalt: recoverySaltBytes,
    encryptedVEK_recovery: recoveryWrappedBytes,
    vekVersion,
    cloudLinked: true,
    isRevoked: false,
    revokedAt: null,
    createdAt: existingLocalMeta?.createdAt || Date.now(),
    updatedAt: Date.now(),
  });

  // 5. Enroll recovered device in Firestore with its own envelope
  const now = new Date().toISOString();
  await setDoc(deviceDocRef, {
    deviceId,
    userId: auth.currentUser.uid,
    deviceName,
    devicePublicKey: identityPublicKey,
    wrappedVEK: arrayBufferToBase64(encryptedVEK),
    deviceSalt: arrayBufferToBase64(localSalt),
    enrolledAt: now,
    enrolledByDeviceId: 'recovery-key',
    isRevoked: false,
    revokedAt: null,
    acknowledgedVekVersion: vekVersion,
  }, { merge: true });

  // 6. Security audit event logging (never logs recovery key)
  try {
    const eventsCol = collection(db, 'vaults', vaultId, 'events');
    await setDoc(doc(eventsCol), {
      event: 'device_enrolled_via_recovery',
      deviceId,
      timestamp: now,
    });
  } catch (e) {}

  return {
    vek,
    deviceId,
  };
}

/**
 * Finds the single canonical cloud vault ID for a user.
 * 1. Checks /users/{userId}.vaultId
 * 2. Queries /vaults where ownerId == userId
 * 
 * @param {object} user - Firebase Auth user
 * @returns {Promise<string|null>}
 */
export async function getCanonicalCloudVaultId(user) {
  if (!user || !user.uid) return null;
  // Canonical rule: If a user is signed in to cloud, the primary canonical vault document key IS user.uid
  // This guarantees request.auth.uid == vaultId unconditionally in all Firestore security rules.
  return user.uid;
}

/**
 * Re-encrypts all local entries from oldVEK to newVEK and queues them for cloud sync.
 * This guarantees pre-existing local credentials on Device 2 are migrated to the shared
 * canonical VEK so all trusted devices can decrypt them.
 * 
 * @param {CryptoKey} oldVEK - Old local VEK
 * @param {CryptoKey} newVEK - Canonical cloud VEK
 * @returns {Promise<{ migrated: number }>}
 */
export async function reencryptLocalEntriesWithNewVEK(oldVEK, newVEK) {
  if (!oldVEK || !newVEK) return { migrated: 0 };
  const { areKeysEqual } = await import('../crypto/key-manager.js');
  if (await areKeysEqual(oldVEK, newVEK)) {
    return { migrated: 0 };
  }
  let migrated = 0;

  try {
    const entries = await getAllEntries();
    for (const entry of entries) {
      if (!entry || !entry.id || !entry.ciphertext || !entry.iv) continue;
      try {
        const plaintext = await decryptEntry(
          entry.ciphertext,
          entry.iv,
          oldVEK,
          entry.id,
          entry.type || null
        );

        const actualType = plaintext.type || entry.type || 'login';

        const { iv: newIv, ciphertext: newCiphertext } = await encryptEntry(
          plaintext,
          newVEK,
          entry.id,
          actualType
        );

        const updatedEntry = {
          ...entry,
          type: actualType,
          iv: newIv,
          ciphertext: newCiphertext,
          updatedAt: Date.now(),
          syncStatus: 'pending',
        };

        await saveEntryAtomic(updatedEntry, { operation: 'update' });
        migrated++;
      } catch (e) {
        console.warn(`[VaultGuard] Could not re-encrypt entry ${entry.id}:`, e.message);
      }
    }
  } catch (err) {
    console.warn('[VaultGuard] Re-encryption batch error:', err.message);
  }

  return { migrated };
}

/**
 * Enqueues all local IndexedDB entries into sync_queue.
 * Ensures that any credentials created offline or prior to cloud account linking
 * are immediately uploaded to Firestore upon linking or reconnecting.
 * Idempotent: uses stable operation IDs so duplicate calls do not create duplicate queue tasks.
 * 
 * @returns {Promise<number>} Number of entries enqueued
 */
export async function queueAllLocalEntriesForSync() {
  try {
    const entries = await getAllEntries(true);
    if (!entries || entries.length === 0) return 0;

    let count = 0;
    for (const entry of entries) {
      if (!entry || !entry.id) continue;
      const opType = entry.isDeleted ? 'delete' : 'create';
      const operationId = `initial-sync-${entry.id}`;
      await enqueueSyncOperation('entry', entry.id, opType, entry, { operationId });
      count++;
    }
    return count;
  } catch (err) {
    console.warn('[VaultGuard] Error queuing local entries for sync:', err.message);
    return 0;
  }
}

/**
 * Ensures the cloud user, vault, and primary device documents are provisioned in Firestore.
 * Idempotent: Checks if documents already exist before creating.
 * 
 * @param {object} [userObj] Optional Firebase Auth user
 * @returns {Promise<{ vaultId: string, deviceId: string }>}
 */
export async function ensureCloudVaultAndDeviceProvisioned(userObj = null) {
  let vaultMeta = await getVaultMeta();
  if (!vaultMeta || !vaultMeta.cloudLinked) {
    return { vaultId: null, deviceId: null };
  }

  const auth = getFirebaseAuth();
  const user = userObj || auth?.currentUser;
  if (!user) {
    return { vaultId: null, deviceId: null };
  }

  const db = getFirebaseDb();
  if (!db) {
    return { vaultId: null, deviceId: null };
  }

  const userDocRef = doc(db, 'users', user.uid);
  const canonicalVaultId = await getCanonicalCloudVaultId(user) || user.uid;
  const legacyVaultId = (vaultMeta?.vaultId && vaultMeta.vaultId !== canonicalVaultId) ? vaultMeta.vaultId : null;

  let vaultId = canonicalVaultId;
  if (vaultMeta && vaultMeta.vaultId !== vaultId) {
    vaultMeta.vaultId = vaultId;
    await setVaultMeta(vaultMeta);
  }

  const deviceId = await getDeviceId();
  const identityPublicKey = await getDeviceIdentityPublicKey('base64');
  const now = new Date().toISOString();

  // If a legacy vault document existed (e.g. random UUID), copy master key envelope to user.uid
  let legacyMasterEnvelope = null;
  if (legacyVaultId) {
    try {
      const legSnap = await getDoc(doc(db, 'vaults', legacyVaultId));
      if (legSnap.exists()) {
        legacyMasterEnvelope = legSnap.data();
      }
    } catch (e) {}
  }

  // 1. Provision /users/{userId} if not existing or ensure vaultId is attached
  try {
    const userSnap = await getDoc(userDocRef);
    if (!userSnap.exists()) {
      await setDoc(userDocRef, {
        userId: user.uid,
        email: user.email || '',
        vaultId: vaultId,
        plan: 'free',
        maxDevices: 1,
        deviceCount: 1,
        primaryDeviceId: deviceId,
        enrolledDeviceIds: [deviceId],
        createdAt: now,
        updatedAt: now,
      });
    } else {
      const udata = userSnap.data() || {};
      const isPro = udata.plan === 'premium' || udata.plan === 'pro';
      const currentEnrolled = Array.isArray(udata.enrolledDeviceIds) ? udata.enrolledDeviceIds : [];
      const isAlready = currentEnrolled.includes(deviceId);
      if (!isPro && !isAlready && currentEnrolled.length >= 1) {
        const limitErr = new Error('Device limit reached for Free plan. Upgrade to Pro for multi-device sync.');
        limitErr.code = 'DEVICE_LIMIT_EXCEEDED';
        limitErr.userId = user.uid;
        limitErr.currentCount = currentEnrolled.length;
        limitErr.maxAllowed = 1;
        throw limitErr;
      }
      const updatedEnrolled = isPro
        ? Array.from(new Set([...currentEnrolled, deviceId]))
        : (currentEnrolled.length > 0 ? currentEnrolled : [deviceId]);
      await setDoc(userDocRef, {
        vaultId: vaultId,
        plan: isPro ? 'premium' : (udata.plan || 'free'),
        maxDevices: isPro ? 10 : 1,
        deviceCount: updatedEnrolled.length,
        enrolledDeviceIds: updatedEnrolled,
        primaryDeviceId: udata.primaryDeviceId || deviceId,
        ...(legacyMasterEnvelope?.masterSalt && legacyMasterEnvelope?.masterWrappedVEK && !udata.masterSalt ? {
          masterSalt: legacyMasterEnvelope.masterSalt,
          masterWrappedVEK: legacyMasterEnvelope.masterWrappedVEK,
          masterKdfIterations: legacyMasterEnvelope.masterKdfIterations || 600000,
          masterKeyConfiguredAt: legacyMasterEnvelope.masterKeyConfiguredAt || now,
        } : {}),
        updatedAt: now
      }, { merge: true });
    }
  } catch (e) {
    if (e.code === 'DEVICE_LIMIT_EXCEEDED') throw e;
    console.warn('[VaultGuard] User doc provisioning note:', e.message);
  }

  // 2. Provision /vaults/{vaultId} if not existing
  try {
    const vaultDocRef = doc(db, 'vaults', vaultId);
    const vaultSnap = await getDoc(vaultDocRef);
    if (!vaultSnap.exists()) {
      await setDoc(vaultDocRef, {
        vaultId,
        ownerId: user.uid,
        vekVersion: vaultMeta?.vekVersion || 1,
        deviceCount: 1,
        ...(legacyMasterEnvelope?.masterSalt && legacyMasterEnvelope?.masterWrappedVEK ? {
          masterSalt: legacyMasterEnvelope.masterSalt,
          masterWrappedVEK: legacyMasterEnvelope.masterWrappedVEK,
          masterKdfIterations: legacyMasterEnvelope.masterKdfIterations || 600000,
          masterKeyConfiguredAt: legacyMasterEnvelope.masterKeyConfiguredAt || now,
        } : {}),
        createdAt: now,
        updatedAt: now,
      });
    } else if (legacyMasterEnvelope?.masterSalt && legacyMasterEnvelope?.masterWrappedVEK && !vaultSnap.data()?.masterWrappedVEK) {
      await setDoc(vaultDocRef, {
        masterSalt: legacyMasterEnvelope.masterSalt,
        masterWrappedVEK: legacyMasterEnvelope.masterWrappedVEK,
        masterKdfIterations: legacyMasterEnvelope.masterKdfIterations || 600000,
        masterKeyConfiguredAt: legacyMasterEnvelope.masterKeyConfiguredAt || now,
        updatedAt: now,
      }, { merge: true });
    }
  } catch (e) {
    console.warn('[VaultGuard] Vault doc provisioning note:', e.message);
  }

  // 3. Provision /vaults/{vaultId}/devices/{userId}_{deviceId}
  try {
    const compositeDeviceId = `${user.uid}_${deviceId}`;
    const deviceDocRef = doc(db, 'vaults', vaultId, 'devices', compositeDeviceId);
    let deviceExists = false;
    let isDeviceRevoked = false;
    let revokedData = null;
    try {
      const deviceSnap = await getDoc(deviceDocRef);
      deviceExists = deviceSnap.exists();
      if (deviceExists && deviceSnap.data()?.isRevoked === true) {
        isDeviceRevoked = true;
        revokedData = deviceSnap.data();
      }
    } catch (dErr) {
      console.warn('[VaultGuard] Device check note:', dErr.message);
    }

    if (isDeviceRevoked) {
      const { handleRevokedDeviceLockdown } = await import('./cloud-auth.js');
      await handleRevokedDeviceLockdown(revokedData);
      const revokedErr = new Error('This device was previously revoked by the vault owner. Access to this cloud vault is permanently blocked.');
      revokedErr.code = 'DEVICE_REVOKED';
      throw revokedErr;
    }

    if (!deviceExists) {
      // Check device enrollment capacity
      const limitCheck = await checkDeviceEnrollmentLimit(vaultId, user.uid);
      const { isPremiumActive } = await import('./subscription.js');
      const isLocalPro = isPremiumActive();
      if (limitCheck.allowed || isLocalPro) {
        await setDoc(deviceDocRef, {
          deviceId,
          userId: user.uid,
          deviceName: 'Android Device',
          devicePublicKey: identityPublicKey,
          enrolledAt: now,
          enrolledByDeviceId: 'primary',
          isRevoked: false,
          revokedAt: null,
          acknowledgedVekVersion: vaultMeta?.vekVersion || 1,
        });

        try {
          const devicesCol = collection(db, 'vaults', vaultId, 'devices');
          const activeDevicesSnap = await getDocs(query(devicesCol, where('userId', '==', user.uid), where('isRevoked', '==', false)));
          const activeCount = activeDevicesSnap.size;
          await setDoc(userDocRef, { deviceCount: activeCount, updatedAt: now }, { merge: true }).catch(() => {});
          await setDoc(doc(db, 'vaults', vaultId), { ownerId: user.uid, deviceCount: activeCount, updatedAt: now }, { merge: true }).catch(() => {});
        } catch (cErr) {}
      } else {
        const limitErr = new Error('Device limit reached for Free plan. Upgrade to Pro for multi-device sync.');
        limitErr.code = 'DEVICE_LIMIT_EXCEEDED';
        limitErr.userId = user.uid;
        limitErr.currentCount = limitCheck.currentCount;
        limitErr.maxAllowed = limitCheck.maxAllowed;
        throw limitErr;
      }
    }
  } catch (e) {
    if (e.code === 'DEVICE_LIMIT_EXCEEDED' || e.code === 'DEVICE_REVOKED') throw e;
    console.warn('[VaultGuard] Device doc provisioning note:', e.message);
  }

  // 4. Back up Master Password envelope ONLY if cloud has no envelope yet (NEVER overwrite existing)
  try {
    const activeVEK = getActiveVEK();
    const vaultDocRef = doc(db, 'vaults', vaultId);
    const vSnap = await getDoc(vaultDocRef).catch(() => null);
    if (!vSnap?.data()?.masterWrappedVEK && activeVEK && vaultMeta?.salt && vaultMeta?.encryptedVEK) {
      await setupVaultMasterKeyCloudEnvelope({
        vaultId,
        activeVEK,
        cachedSalt: vaultMeta.salt,
        cachedWrappedVEK: vaultMeta.encryptedVEK,
      }).catch((e) => {
        console.warn('[VaultGuard] Envelope sync note in provisioning:', e.message);
      });
    }
  } catch (envErr) {}

  // 6. Ensure all pre-existing / offline local entries are queued into sync_queue
  await queueAllLocalEntriesForSync().catch(() => {});

  return { vaultId, deviceId };
}

/**
 * Connects a cloud account with strict subscription limit enforcement, canonical vault
 * discovery, zero-knowledge VEK unwrap, and automatic local credential exchange.
 * 
 * Invariants:
 * - Free tier devices beyond limit are strictly rejected and signed out immediately.
 * - Allowed devices bind to the canonical cloud vault and share the exact same VEK.
 * - Any local credentials pre-existing on this device are re-encrypted with canonical VEK and synced.
 * 
 * @param {object} params
 * @param {string} [params.email]
 * @param {string} [params.password]
 * @param {string} [params.masterPassword]
 * @param {string} [params.deviceName='Android Device']
 * @returns {Promise<{ success: boolean, vaultId: string, deviceId: string, isPrimary: boolean }>}
 */
export async function connectCloudAccountWithEnforcement({
  email,
  password,
  masterPassword = null,
  deviceName = 'Android Device',
}) {
  const auth = getFirebaseAuth();
  const db = getFirebaseDb();
  if (!auth || !db) {
    throw new Error('Cloud sync service is not initialized');
  }

  // 1. Authenticate with Firebase if not already authenticated
  let user = auth.currentUser;
  if (!user || (email && user.email?.toLowerCase() !== email.toLowerCase())) {
    const { signInWithEmail } = await import('./cloud-auth.js');
    const authRes = await signInWithEmail(email, password);
    user = authRes.user;
  }

  const deviceId = await getDeviceId();
  let canonicalVaultId = user.uid;
  if (!canonicalVaultId) {
    canonicalVaultId = await getCanonicalCloudVaultId(user);
  }
  if (!canonicalVaultId) {
    canonicalVaultId = user.uid;
  }

  const compositeDeviceId = `${user.uid}_${deviceId}`;
  const localMeta = await getVaultMeta();
  const oldLocalVEK = isVaultUnlocked() ? getActiveVEK() : null;
  const effectiveMasterPassword = masterPassword || password;

  // 2. Parallel fetch of user doc, device doc, vault doc & subscription
  const { refreshSubscriptionStatus } = await import('./subscription.js');
  const userDocRef = doc(db, 'users', user.uid);
  const deviceDocRef = doc(db, 'vaults', canonicalVaultId, 'devices', compositeDeviceId);
  const vaultDocRef = doc(db, 'vaults', canonicalVaultId);

  const [userSnap, deviceSnap, vaultSnap] = await Promise.all([
    getDoc(userDocRef).catch((err) => {
      console.warn('[VaultGuard] Error fetching user doc:', err.message);
      return null;
    }),
    getDoc(deviceDocRef).catch(() => null),
    getDoc(vaultDocRef).catch(() => null),
    refreshSubscriptionStatus(user.uid).catch(() => {}),
  ]);

  const deviceExists = deviceSnap ? deviceSnap.exists() : false;
  const deviceSnapData = deviceExists ? deviceSnap.data() : null;

  // Revocation gatekeeper: permanently reject connection attempts from revoked devices FIRST
  if (deviceSnapData && deviceSnapData.isRevoked === true) {
    const { handleRevokedDeviceLockdown } = await import('./cloud-auth.js');
    await handleRevokedDeviceLockdown(deviceSnapData);
    const revokedErr = new Error('This device was previously revoked by the vault owner. Access to this cloud vault is permanently blocked.');
    revokedErr.code = 'DEVICE_REVOKED';
    throw revokedErr;
  }

  const userData = (userSnap && userSnap.exists()) ? (userSnap.data() || {}) : {};

  // Determine user plan & enrollment from /users/{uid}
  const isPro = userData.plan === 'premium' || userData.plan === 'pro';

  const enrolledDeviceIds = Array.isArray(userData.enrolledDeviceIds)
    ? userData.enrolledDeviceIds
    : (userData.primaryDeviceId ? [userData.primaryDeviceId] : []);
  const isAlreadyEnrolled = enrolledDeviceIds.includes(deviceId) || (deviceExists && !deviceSnapData?.isRevoked);
  const registeredCount = typeof userData.deviceCount === 'number'
    ? userData.deviceCount
    : enrolledDeviceIds.length;

  // Free tier multi-device limit check:
  // On the free plan, strictly 1 active device is permitted.
  // Same device reconnecting (isAlreadyEnrolled = true) is ALWAYS allowed without duplicate records or paywalls.
  // Genuinely DIFFERENT devices (isAlreadyEnrolled = false) are strictly blocked with DEVICE_LIMIT_EXCEEDED.
  let updatedEnrolled;
  if (!isPro) {
    const hasExistingDevice = (registeredCount >= 1 || enrolledDeviceIds.length >= 1) && !isAlreadyEnrolled;
    if (hasExistingDevice) {
      // Genuinely different device trying to add second device on Free plan — block
      const limitErr = new Error('Device limit reached for Free plan (1/1 device). Multi-device sync requires VaultGuard Pro.');
      limitErr.code = 'DEVICE_LIMIT_EXCEEDED';
      limitErr.userId = user.uid;
      limitErr.currentCount = Math.max(1, registeredCount, enrolledDeviceIds.length);
      limitErr.maxAllowed = 1;
      throw limitErr;
    }
    // Reconnecting the same enrolled device or enrolling initial device on Free plan
    updatedEnrolled = [deviceId];
  } else {
    updatedEnrolled = Array.from(new Set([...enrolledDeviceIds, deviceId]));
    if (updatedEnrolled.length > 10) {
      const limitErr = new Error('Device limit reached for Pro plan (maximum 10 devices).');
      limitErr.code = 'DEVICE_LIMIT_EXCEEDED';
      limitErr.userId = user.uid;
      limitErr.currentCount = registeredCount;
      limitErr.maxAllowed = 10;
      throw limitErr;
    }
  }

  const vaultData = (vaultSnap && vaultSnap.exists()) ? (vaultSnap.data() || {}) : {};

  let salt = vaultData.masterSalt || userData.masterSalt;
  let wrappedVEK = vaultData.masterWrappedVEK || userData.masterWrappedVEK;

  // Fallback to legacy vault doc if envelope was stored under legacy UUID
  if ((!salt || !wrappedVEK) && userData.vaultId && userData.vaultId !== user.uid) {
    try {
      const legSnap = await getDoc(doc(db, 'vaults', userData.vaultId));
      if (legSnap && legSnap.exists()) {
        const legData = legSnap.data();
        salt = salt || legData.masterSalt;
        wrappedVEK = wrappedVEK || legData.masterWrappedVEK;
      }
    } catch (e) {}
  }

  // 4. Zero-knowledge VEK unwrap / derivation (Highly Optimized)
  let canonicalVEK = null;
  let usedSaltBytes = null;
  let usedWrappedBytes = null;

  if (salt && wrappedVEK) {
    // Check if current device already holds this exact salt and unlocked VEK
    const localSaltB64 = localMeta?.salt ? (typeof localMeta.salt === 'string' ? localMeta.salt : arrayBufferToBase64(localMeta.salt)) : null;
    if (oldLocalVEK && localSaltB64 === salt) {
      // Fast path: Device 1 already has the unlocked key and identical envelope! (0 PBKDF2 iterations)
      canonicalVEK = oldLocalVEK;
      usedSaltBytes = localMeta.salt;
      usedWrappedBytes = localMeta.encryptedVEK;
    } else if (oldLocalVEK && !effectiveMasterPassword) {
      // Device is already unlocked in memory: adopt active key and envelope
      canonicalVEK = oldLocalVEK;
      usedSaltBytes = localMeta?.salt || generateSalt();
      usedWrappedBytes = localMeta?.encryptedVEK;
    } else {
      // Device 2 path: PBKDF2 derived ONCE to unwrap canonical VEK
      const masterSaltBytes = new Uint8Array(base64ToArrayBuffer(salt));
      const masterWrappedBytes = base64ToArrayBuffer(wrappedVEK);
      const masterKEK = await deriveKEK(effectiveMasterPassword, masterSaltBytes);
      try {
        canonicalVEK = await unwrapVEK(masterWrappedBytes, masterKEK);
      } catch (e) {
        throw new Error('Master Password incorrect. Enter the vault Master Password used on your primary device.');
      }
      usedSaltBytes = masterSaltBytes;
      usedWrappedBytes = masterWrappedBytes;
    }
  } else if (oldLocalVEK) {
    // Primary device initial cloud setup: reuse localMeta salt & encryptedVEK (0 PBKDF2 iterations)
    canonicalVEK = oldLocalVEK;
    usedSaltBytes = localMeta?.salt;
    usedWrappedBytes = localMeta?.encryptedVEK;

    const envRes = await setupVaultMasterKeyCloudEnvelope({
      vaultId: canonicalVaultId,
      masterPassword: effectiveMasterPassword,
      activeVEK: canonicalVEK,
      cachedSalt: usedSaltBytes,
      cachedWrappedVEK: usedWrappedBytes,
    });
    if (envRes?.masterSalt) {
      salt = envRes.masterSalt;
    }
    if (envRes?.masterWrappedVEK) {
      wrappedVEK = envRes.masterWrappedVEK;
    }
  } else if (effectiveMasterPassword) {
    // Fresh setup (e.g. creating new account after GDPR wipe or initial cloud signup)
    const { generateVEK, wrapVEK } = await import('../crypto/key-wrap.js');
    const { generateSalt, deriveKEK } = await import('../crypto/kdf.js');
    canonicalVEK = await generateVEK();
    usedSaltBytes = generateSalt();
    const masterKEK = await deriveKEK(effectiveMasterPassword, usedSaltBytes);
    usedWrappedBytes = await wrapVEK(canonicalVEK, masterKEK);

    const envRes = await setupVaultMasterKeyCloudEnvelope({
      vaultId: canonicalVaultId,
      masterPassword: effectiveMasterPassword,
      activeVEK: canonicalVEK,
      cachedSalt: usedSaltBytes,
      cachedWrappedVEK: usedWrappedBytes,
    });
    if (envRes?.masterSalt) {
      salt = envRes.masterSalt;
    }
    if (envRes?.masterWrappedVEK) {
      wrappedVEK = envRes.masterWrappedVEK;
    }
  } else {
    throw new Error('Cloud vault has not yet been initialized with a Master Password envelope. Open Cloud Sync on primary device to initialize.');
  }

  // 5. Account switching isolation: if local vault was linked to a different cloud account,
  // wipe previous account's local data so the new account never inherits previous credentials or keys
  const isDifferentCloudAccount = localMeta?.cloudLinked && localMeta?.vaultId && localMeta.vaultId !== canonicalVaultId;
  if (isDifferentCloudAccount) {
    const { wipeAllVaultData } = await import('../db/database.js');
    await wipeAllVaultData();
  } else if (oldLocalVEK && canonicalVEK) {
    const { areKeysEqual } = await import('../crypto/key-manager.js');
    const same = await areKeysEqual(oldLocalVEK, canonicalVEK);
    if (!same) {
      await reencryptLocalEntriesWithNewVEK(oldLocalVEK, canonicalVEK);
    }
  }

  // 6. Update local vault_meta using the already-computed salt and encryptedVEK (preserving recovery key & user settings)
  const identityPublicKey = await getDeviceIdentityPublicKey('base64');
  const vekVersion = vaultData.vekVersion || localMeta?.vekVersion || 1;
  const preservedLocalFields = isDifferentCloudAccount
    ? (localMeta?.settings ? { settings: localMeta.settings } : {})
    : (localMeta || {});

  await setVaultMeta({
    ...preservedLocalFields,
    id: 'master',
    vaultId: canonicalVaultId,
    deviceId,
    salt: usedSaltBytes || generateSalt(),
    encryptedVEK: usedWrappedBytes,
    vekVersion,
    cloudLinked: true,
    isRevoked: false,
    revokedAt: null,
    createdAt: (!isDifferentCloudAccount && localMeta?.createdAt) ? localMeta.createdAt : Date.now(),
    updatedAt: Date.now(),
  });

  const { setVaultUnlockedState } = await import('./vault.js');
  await setVaultUnlockedState(canonicalVEK, effectiveMasterPassword);

  // 7. Ordered writes to Firestore (vault first, then user, then device)
  const now = new Date().toISOString();

  const finalSalt = salt || (usedSaltBytes ? (typeof usedSaltBytes === 'string' ? usedSaltBytes : arrayBufferToBase64(usedSaltBytes)) : null);
  const finalWrapped = wrappedVEK || (usedWrappedBytes ? (typeof usedWrappedBytes === 'string' ? usedWrappedBytes : arrayBufferToBase64(usedWrappedBytes)) : null);

  // Create parent vault doc first so subcollection permissions succeed
  const vaultPayload = {
    vaultId: canonicalVaultId,
    ownerId: user.uid,
    masterKdfIterations: 600000,
    masterKeyConfiguredAt: userData.masterKeyConfiguredAt || now,
    deviceCount: updatedEnrolled.length,
    maxDevices: isPro ? 10 : 1,
    vekVersion: vekVersion,
    updatedAt: now,
    createdAt: userData.createdAt || now,
  };

  if (finalSalt) {
    vaultPayload.masterSalt = finalSalt;
  }
  if (finalWrapped) {
    vaultPayload.masterWrappedVEK = finalWrapped;
  }

  await setDoc(vaultDocRef, vaultPayload, { merge: true });

  await setDoc(userDocRef, {
    userId: user.uid,
    email: user.email || email || '',
    vaultId: canonicalVaultId,
    plan: isPro ? 'premium' : (userData.plan || 'free'),
    maxDevices: isPro ? 10 : 1,
    deviceCount: updatedEnrolled.length,
    primaryDeviceId: (!isPro || !userData.primaryDeviceId) ? (deviceId || '') : (userData.primaryDeviceId || deviceId || ''),
    enrolledDeviceIds: updatedEnrolled,
    updatedAt: now,
  }, { merge: true });

  await setDoc(deviceDocRef, {
    deviceId: deviceId || '',
    userId: user.uid,
    deviceName: deviceName || 'Android Device',
    devicePublicKey: identityPublicKey || '',
    enrolledAt: deviceExists && deviceSnapData?.enrolledAt ? deviceSnapData.enrolledAt : now,
    enrolledByDeviceId: isAlreadyEnrolled ? 'cloud-login-auth' : (enrolledDeviceIds.length === 0 ? 'primary' : 'cloud-login-auth'),
    isRevoked: false,
    revokedAt: null,
    acknowledgedVekVersion: vekVersion,
  }, { merge: true });

  // 8. CRUCIAL: Push local entries to cloud FIRST, then pull remote state
  // Uses shared sync orchestrator: queue → push → pull → listener → finalize
  // This prevents pullAllRemoteEntries from deleting local-only entries
  await queueAllLocalEntriesForSync();

  const { performInitialCloudSync } = await import('./sync-engine.js');
  await performInitialCloudSync().catch((syncErr) => {
    console.warn('[VaultGuard] Initial cloud sync error:', syncErr?.message || syncErr);
  });

  // 9. Rebuild in-memory search index & sync native AutoFill across all combined entries
  try {
    const { buildSearchIndex } = await import('./search.js');
    const allActive = await getAllEntries();
    await buildSearchIndex(allActive, canonicalVEK);
    const { syncAllVaultCredentialsToNative } = await import('./autofill.js');
    syncAllVaultCredentialsToNative(canonicalVEK).catch(() => {});
    if (typeof window !== 'undefined' && window.dispatchEvent) {
      window.dispatchEvent(new CustomEvent('vaultguard:vault-updated', {
        detail: { total: allActive.length, syncLinked: true }
      }));
    }
  } catch (indexErr) {
    console.warn('[VaultGuard] Post-connection search index rebuild note:', indexErr.message);
  }

  return {
    success: true,
    vaultId: canonicalVaultId,
    deviceId,
    isPrimary: !salt || !wrappedVEK,
  };
}

/**
 * Configures a zero-knowledge Master Password key envelope on the Firestore vault document.
 * Wraps VEK with KEK derived from Master Password (PBKDF2-SHA256 600,000 + AES-KW).
 * Reuses existing local envelope salt/ciphertext when available to avoid redundant PBKDF2 computations.
 * Invariant: Master Password is NEVER sent to the cloud. Only the salt and wrapped ciphertext.
 * 
 * @param {object} params
 * @param {string} params.vaultId
 * @param {string} [params.masterPassword]
 * @param {CryptoKey} [params.activeVEK]
 * @param {Uint8Array|ArrayBuffer|string} [params.cachedSalt]
 * @param {ArrayBuffer|string} [params.cachedWrappedVEK]
 * @returns {Promise<void>}
 */
export async function setupVaultMasterKeyCloudEnvelope({
  vaultId,
  masterPassword = null,
  activeVEK = null,
  cachedSalt = null,
  cachedWrappedVEK = null,
}) {
  if (!vaultId) {
    throw new Error('vaultId is required');
  }

  const auth = getFirebaseAuth();
  const db = getFirebaseDb();
  if (!db) throw new Error('Firestore is not initialized');

  let saltB64 = null;
  let wrappedB64 = null;

  if (cachedSalt && cachedWrappedVEK) {
    saltB64 = typeof cachedSalt === 'string' ? cachedSalt : arrayBufferToBase64(cachedSalt);
    wrappedB64 = typeof cachedWrappedVEK === 'string' ? cachedWrappedVEK : arrayBufferToBase64(cachedWrappedVEK);
  } else {
    const localMeta = await getVaultMeta();
    if (localMeta && localMeta.salt && localMeta.encryptedVEK) {
      saltB64 = typeof localMeta.salt === 'string' ? localMeta.salt : arrayBufferToBase64(localMeta.salt);
      wrappedB64 = typeof localMeta.encryptedVEK === 'string' ? localMeta.encryptedVEK : arrayBufferToBase64(localMeta.encryptedVEK);
    } else {
      if (!masterPassword) {
        throw new Error('masterPassword is required to configure cloud master key');
      }
      const vek = activeVEK || getActiveVEK();
      if (!vek) throw new Error('Vault must be unlocked to configure cloud master key');

      const masterSalt = generateSalt();
      const masterKEK = await deriveKEK(masterPassword, masterSalt);
      const masterWrappedVEK = await wrapVEK(vek, masterKEK);
      saltB64 = arrayBufferToBase64(masterSalt);
      wrappedB64 = arrayBufferToBase64(masterWrappedVEK);
    }
  }

  const envelopePayload = {
    masterKdfIterations: 600000,
    masterKeyConfiguredAt: new Date().toISOString(),
  };
  if (saltB64) envelopePayload.masterSalt = saltB64;
  if (wrappedB64) envelopePayload.masterWrappedVEK = wrappedB64;

  const vaultDocRef = doc(db, 'vaults', vaultId);
  const uid = auth?.currentUser?.uid;
  const userDocRef = uid ? doc(db, 'users', uid) : null;

  const vaultPayload = {
    ...envelopePayload,
    vaultId,
    ...(uid ? { ownerId: uid } : {}),
  };

  const writes = [
    setDoc(vaultDocRef, vaultPayload, { merge: true }),
    userDocRef ? setDoc(userDocRef, { ...envelopePayload, vaultId, updatedAt: new Date().toISOString() }, { merge: true }).catch((e) => {
      console.warn('[VaultGuard] Could not persist envelope to user doc:', e.message);
    }) : Promise.resolve(),
  ];

  if (uid && vaultId !== uid) {
    const userVaultDocRef = doc(db, 'vaults', uid);
    writes.push(setDoc(userVaultDocRef, { ...vaultPayload, vaultId: uid, ownerId: uid }, { merge: true }).catch(() => {}));
  }

  await Promise.all(writes);

  return {
    masterSalt: saltB64,
    masterWrappedVEK: wrappedB64,
  };
}

/**
 * Enrolls this device into an existing cloud vault asynchronously using the Master Password.
 * Device 1 does NOT need to be online.
 * 
 * @param {object} params
 * @param {string} params.masterPassword
 * @param {string} [params.deviceName='Android Device']
 * @param {string} [params.recoveryKey]
 * @returns {Promise<{ success: boolean, vaultId: string, deviceId: string, vek: CryptoKey }>}
 */
/**
 * Enrolls this device into an existing cloud vault asynchronously using the Master Password or Recovery Key.
 * Supports independent per-device Master Passwords (authPassword unlocks existing cloud VEK, masterPassword
 * encrypts the key envelope on this device).
 * 
 * @param {object} params
 * @param {string} params.masterPassword - Password to protect THIS device
 * @param {string} [params.authPassword=null] - Existing Master Password if different from masterPassword
 * @param {string} [params.deviceName='Android Device']
 * @param {string} [params.recoveryKey=null] - 24-word recovery key
 * @returns {Promise<{ success: boolean, vaultId: string, deviceId: string, vek: CryptoKey }>}
 */
export async function enrollDeviceWithMasterPassword({
  masterPassword,
  authPassword = null,
  deviceName = 'Android Device',
  recoveryKey = null,
}) {
  const auth = getFirebaseAuth();
  const db = getFirebaseDb();
  const user = auth?.currentUser;

  if (!user || !db) {
    throw new Error('Authenticated cloud session required to enroll device');
  }

  const effectiveAuthPassword = authPassword || masterPassword;

  // 1. Fetch user doc to get vaultId
  const userDocRef = doc(db, 'users', user.uid);
  let userSnap = null;
  let userData = {};
  try {
    userSnap = await getDoc(userDocRef);
    if (userSnap.exists()) {
      userData = userSnap.data() || {};
    }
  } catch (err) {
    console.warn('[VaultGuard] Error fetching user doc:', err.message);
  }

  let vaultId = userData.vaultId || null;
  if (!vaultId) {
    try {
      const vaultsCol = collection(db, 'vaults');
      const q = query(vaultsCol, where('ownerId', '==', user.uid));
      const vaultsSnap = await getDocs(q);
      if (!vaultsSnap.empty) {
        vaultId = vaultsSnap.docs[0].id;
      }
    } catch (e) {
      console.warn('[VaultGuard] Vault query note:', e.message);
    }
  }

  if (!vaultId) {
    vaultId = user.uid;
  }

  const { initDeviceIdentity } = await import('../crypto/device-identity.js');
  await initDeviceIdentity().catch(() => {});

  let deviceId = await getDeviceId();
  let compositeDeviceId = `${user.uid}_${deviceId}`;
  let deviceDocRef = doc(db, 'vaults', vaultId, 'devices', compositeDeviceId);
  let deviceSnap = { exists: () => false };
  try {
    deviceSnap = await getDoc(deviceDocRef);
    if (deviceSnap && deviceSnap.exists() && deviceSnap.data()?.isRevoked === true) {
      console.warn('[VaultGuard] This device is revoked by the vault owner');
      const { handleRevokedDeviceLockdown } = await import('./cloud-auth.js');
      await handleRevokedDeviceLockdown(deviceSnap.data());
      const revokedErr = new Error('This device was revoked by the vault owner.');
      revokedErr.code = 'DEVICE_REVOKED';
      throw revokedErr;
    }
  } catch (e) {
    if (e.code === 'DEVICE_REVOKED') throw e;
  }

  // 2. Plan & device limit verification
  const isPro = userData.plan === 'premium' || userData.plan === 'pro';
  const enrolledDeviceIds = Array.isArray(userData.enrolledDeviceIds)
    ? userData.enrolledDeviceIds
    : [];
  const isAlreadyEnrolled = enrolledDeviceIds.includes(deviceId) || (deviceSnap && deviceSnap.exists() && !deviceSnap.data()?.isRevoked);
  const registeredCount = typeof userData.deviceCount === 'number'
    ? userData.deviceCount
    : enrolledDeviceIds.length;

  if (!isPro) {
    if ((registeredCount >= 1 || enrolledDeviceIds.length >= 1) && !isAlreadyEnrolled) {
      const limitErr = new Error('Device limit reached for Free plan (1/1 device). Multi-device sync requires VaultGuard Pro.');
      limitErr.code = 'DEVICE_LIMIT_EXCEEDED';
      limitErr.userId = user.uid;
      limitErr.currentCount = Math.max(1, registeredCount, enrolledDeviceIds.length);
      limitErr.maxAllowed = 1;
      throw limitErr;
    }
  } else {
    if (!isAlreadyEnrolled && registeredCount >= 10) {
      const limitErr = new Error('Device limit reached for Pro plan (maximum 10 devices).');
      limitErr.code = 'DEVICE_LIMIT_EXCEEDED';
      limitErr.userId = user.uid;
      limitErr.currentCount = registeredCount;
      limitErr.maxAllowed = 10;
      throw limitErr;
    }
  }

  // 3. Fetch vault doc
  const vaultDocRef = doc(db, 'vaults', vaultId);
  let vaultSnap = null;
  let vaultData = {};
  try {
    vaultSnap = await getDoc(vaultDocRef);
    if (vaultSnap.exists()) {
      vaultData = vaultSnap.data() || {};
    }
  } catch (e) {}

  const salt = vaultData.masterSalt || userData.masterSalt;
  const wrapped = vaultData.masterWrappedVEK || userData.masterWrappedVEK;

  // 4. Unwrap VEK using Master Password or Recovery Key
  let vek = null;
  const now = new Date().toISOString();

  if (recoveryKey && (vaultData.recoverySalt || userData.recoverySalt)) {
    // Ultra-sensitive recovery key flow with strict rate limiting
    checkRecoveryRateLimit();

    const recSalt = vaultData.recoverySalt || userData.recoverySalt;
    const recWrapped = vaultData.recoveryWrappedVEK || userData.recoveryWrappedVEK;
    const normalizedKey = parseRecoveryKey(recoveryKey);
    const recoverySaltBytes = new Uint8Array(base64ToArrayBuffer(recSalt));
    const recoveryWrappedBytes = base64ToArrayBuffer(recWrapped);
    const recoveryKEK = await deriveKEK(normalizedKey, recoverySaltBytes);
    try {
      vek = await unwrapVEK(recoveryWrappedBytes, recoveryKEK);
      resetRecoveryAttempts();
    } catch (e) {
      recordFailedRecoveryAttempt();
      throw new Error('Incorrect Recovery Key. Please verify the 24 words.');
    }

    // Security audit event (strictly zero-knowledge: key is never logged or exposed)
    try {
      const eventsCol = collection(db, 'vaults', vaultId, 'events');
      await setDoc(doc(eventsCol), {
        event: 'device_enrolled_via_recovery',
        deviceId,
        timestamp: now,
      });
    } catch (e) {}
  } else if (salt && wrapped && effectiveAuthPassword) {
    const masterSaltBytes = new Uint8Array(base64ToArrayBuffer(salt));
    const masterWrappedBytes = base64ToArrayBuffer(wrapped);
    const masterKEK = await deriveKEK(effectiveAuthPassword, masterSaltBytes);
    try {
      vek = await unwrapVEK(masterWrappedBytes, masterKEK);
    } catch (e) {
      throw new Error('Incorrect Master Password. Please verify and try again.');
    }
  } else {
    throw new Error('Cloud vault credentials not yet configured on primary device. Open Cloud Sync on primary device to enable.');
  }

  // Re-encrypt any existing local entries if an old local VEK was in use
  const oldLocalVEK = isVaultUnlocked() ? getActiveVEK() : null;
  if (oldLocalVEK && vek) {
    const { areKeysEqual } = await import('../crypto/key-manager.js');
    const same = await areKeysEqual(oldLocalVEK, vek);
    if (!same) {
      await reencryptLocalEntriesWithNewVEK(oldLocalVEK, vek);
    }
  }

  // 5. Wrap VEK for local device storage with this device's Master Password
  const localSalt = generateSalt();
  const localKEK = await deriveKEK(masterPassword, localSalt);
  const encryptedVEK = await wrapVEK(vek, localKEK);
  const identityPublicKey = await getDeviceIdentityPublicKey('base64');
  const vekVersion = vaultData.vekVersion || 1;

  const priorLocalMeta = await getVaultMeta().catch(() => null);
  await setVaultMeta({
    ...(priorLocalMeta || {}),
    id: 'master',
    vaultId,
    deviceId,
    salt: localSalt,
    encryptedVEK,
    vekVersion,
    cloudLinked: true,
    isRevoked: false,
    revokedAt: null,
    createdAt: priorLocalMeta?.createdAt || Date.now(),
    updatedAt: Date.now(),
  });

  // 6. Enroll device in Firestore with its own independent envelope
  await setDoc(deviceDocRef, {
    deviceId,
    userId: user.uid,
    deviceName,
    devicePublicKey: identityPublicKey,
    wrappedVEK: arrayBufferToBase64(encryptedVEK),
    deviceSalt: arrayBufferToBase64(localSalt),
    enrolledAt: now,
    enrolledByDeviceId: recoveryKey ? 'recovery-key' : 'master-password-auth',
    isRevoked: false,
    revokedAt: null,
    acknowledgedVekVersion: vekVersion,
  }, { merge: true });

  let updatedEnrolled;
  let newCount;
  if (!isPro) {
    // Single device on Free plan: adopt current device (seamless reinstall rollover)
    updatedEnrolled = [deviceId];
    newCount = 1;
  } else {
    updatedEnrolled = Array.from(new Set([...enrolledDeviceIds, deviceId]));
    newCount = updatedEnrolled.length;
  }

  try {
    await setDoc(userDocRef, {
      deviceCount: newCount,
      enrolledDeviceIds: updatedEnrolled,
      primaryDeviceId: userData.primaryDeviceId || deviceId,
      updatedAt: now,
    }, { merge: true });
    await setDoc(vaultDocRef, {
      ownerId: user.uid,
      deviceCount: newCount,
      enrolledDeviceIds: updatedEnrolled,
      updatedAt: now,
    }, { merge: true });
  } catch (e) {}

  // 7. Directly unlock the vault locally
  const { setVaultUnlockedState } = await import('./vault.js');
  await setVaultUnlockedState(vek, masterPassword);

  // 8. Queue local entries and trigger initial sync
  // Uses shared sync orchestrator: queue → push → pull → listener → finalize
  // This prevents pullAllRemoteEntries from deleting local-only entries
  await queueAllLocalEntriesForSync();

  const { performInitialCloudSync } = await import('./sync-engine.js');
  await performInitialCloudSync().catch((syncErr) => {
    console.warn('[VaultGuard] Initial cloud sync error:', syncErr?.message || syncErr);
  });

  return {
    success: true,
    vaultId,
    deviceId,
    vek,
  };
}

