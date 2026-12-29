/**
 * VaultGuard — Automatic Cross-Device Sync & Lifecycle Test Suite
 * 
 * Verifies:
 * 1. saveEntryAtomic creates atomic sync queue operation and increments revision.
 * 2. deleteEntryAtomic creates soft-delete tombstone and enqueues delete operation.
 * 3. Master Password Zero-Knowledge Envelope wraps and unwraps VEK asynchronously (No Device 1 online needed).
 * 4. Tampered / wrong Master Password is strictly rejected by AES-KW.
 * 5. Multi-device subscription inheritance (Pro allows device 2, Free blocks device 2).
 * 6. Auto-sync lifecycle listeners (online / visibility) initialize cleanly.
 */

import 'fake-indexeddb/auto';
import { webcrypto } from 'node:crypto';
if (!globalThis.crypto || !globalThis.crypto.subtle) {
  globalThis.crypto = webcrypto;
}

import {
  openDatabase,
  wipeAllVaultData,
  saveEntryAtomic,
  getEntryById,
  getAllEntries,
} from '../src/db/database.js';

import {
  peekPendingOperations,
  getPendingQueueCount,
} from '../src/db/sync-queue.js';

import {
  deleteEntryAtomic,
  initAutoSyncLifecycle,
} from '../src/services/sync-engine.js';

import {
  setupVaultMasterKeyCloudEnvelope,
} from '../src/services/device-trust.js';

import {
  generateVEK,
  wrapVEK,
  unwrapVEK,
} from '../src/crypto/key-wrap.js';

import {
  generateSalt,
  deriveKEK,
} from '../src/crypto/kdf.js';

import {
  arrayBufferToBase64,
  base64ToArrayBuffer,
} from '../src/crypto/encoding.js';

import {
  PLANS,
  MAX_DEVICES,
  canAddDevice,
  checkDeviceEnrollmentLimit,
  _setSubscriptionMockState,
} from '../src/services/subscription.js';

let passed = 0;
let failed = 0;

function assert(condition, message) {
  if (!condition) {
    console.error(`  ✗ FAIL: ${message}`);
    failed++;
    throw new Error(message);
  } else {
    console.log(`  ✓ ${message}`);
    passed++;
  }
}

async function runTests() {
  console.log('\n==================================================');
  console.log('🔄 Starting VaultGuard Auto-Sync & Lifecycle Tests');
  console.log('==================================================\n');

  await wipeAllVaultData();

  // ── 1. Mutation Queuing on Save ──
  console.log('--- 1. Testing Atomic Mutation Queuing on Save ---');
  const entryA = {
    id: 'sync-auto-test-1',
    type: 'login',
    iv: new Uint8Array(12).fill(1),
    ciphertext: new Uint8Array(32).fill(2).buffer,
    category: 'cat-work',
    isFavorite: false,
    syncVersion: 1,
  };

  const { entry: savedEntry, queue: queueOp } = await saveEntryAtomic(entryA);
  assert(savedEntry.id === 'sync-auto-test-1', 'Entry saved with matching ID');
  assert(savedEntry.syncVersion === 1, 'Initial syncVersion is 1');
  assert(queueOp.status === 'pending', 'Sync queue item created with status "pending"');
  assert(queueOp.operation === 'create', 'Sync operation is "create"');

  // Update entry
  const entryAUpdate = {
    ...entryA,
    ciphertext: new Uint8Array(32).fill(9).buffer,
  };
  const { entry: updatedEntry, queue: updateOp } = await saveEntryAtomic(entryAUpdate);
  assert(updatedEntry.syncVersion === 2, 'syncVersion incremented on update (1 -> 2)');
  assert(updateOp.operation === 'update', 'Sync operation recorded as "update"');

  // ── 2. Permanent Logical Entry Deletion ──
  console.log('\n--- 2. Testing Permanent Logical Entry Deletion ---');
  await deleteEntryAtomic('sync-auto-test-1', { forceQueue: true });
  const locallyDeleted = await getEntryById('sync-auto-test-1');
  assert(locallyDeleted === null, 'Entry is immediately removed from IndexedDB (permanent logical deletion)');

  const queueItems = await peekPendingOperations(10);
  const deleteOp = queueItems.find(op => op.entityId === 'sync-auto-test-1' && op.operation === 'delete');
  assert(deleteOp !== undefined, 'Delete operation enqueued in sync_queue');
  assert(deleteOp.payload.ciphertext === undefined, 'Delete queue operation contains NO ciphertext');
  assert(deleteOp.payload.password === undefined, 'Delete queue operation contains NO password');

  // ── 3. Asynchronous Zero-Knowledge Master Password Envelope ──
  console.log('\n--- 3. Testing Asynchronous Master Key Envelope (No Concurrent Device Required) ---');
  const masterPassword = 'CorrectHorseBatteryStaple2026!';
  const originalVEK = await generateVEK();

  // Device 1 creates cloud envelope
  const masterSalt = generateSalt();
  const masterKEK = await deriveKEK(masterPassword, masterSalt);
  const wrappedVEK = await wrapVEK(originalVEK, masterKEK);

  const cloudVaultDoc = {
    vaultId: 'test-shared-vault-uuid',
    masterSalt: arrayBufferToBase64(masterSalt),
    masterWrappedVEK: arrayBufferToBase64(wrappedVEK),
    masterKdfIterations: 600000,
  };

  assert(typeof cloudVaultDoc.masterSalt === 'string', 'masterSalt serialized to Base64');
  assert(typeof cloudVaultDoc.masterWrappedVEK === 'string', 'masterWrappedVEK serialized to Base64');

  // Device 2 derives KEK from entered Master Password and cloud masterSalt
  const dev2SaltBytes = new Uint8Array(base64ToArrayBuffer(cloudVaultDoc.masterSalt));
  const dev2WrappedBytes = base64ToArrayBuffer(cloudVaultDoc.masterWrappedVEK);
  const dev2KEK = await deriveKEK(masterPassword, dev2SaltBytes);
  const dev2UnwrappedVEK = await unwrapVEK(dev2WrappedBytes, dev2KEK);

  assert(dev2UnwrappedVEK instanceof CryptoKey, 'Device 2 unwrapped valid CryptoKey without Device 1 being online');

  // Verify wrong master password strictly fails
  let wrongPwCaught = false;
  try {
    const wrongKEK = await deriveKEK('WrongMasterPassword999!', dev2SaltBytes);
    await unwrapVEK(dev2WrappedBytes, wrongKEK);
  } catch (err) {
    wrongPwCaught = true;
  }
  assert(wrongPwCaught === true, 'Wrong Master Password strictly rejected by AES-KW decryption');

  // ── 4. Multi-Device Subscription Entitlement Inheritance ──
  console.log('\n--- 4. Testing Multi-Device Subscription Entitlements ---');
  
  // Free plan check: 1 device max
  const freeUserDoc = { plan: 'free', maxDevices: 1, deviceCount: 1 };
  assert(canAddDevice(1, freeUserDoc) === false, 'Free tier blocks adding second device (1 >= 1)');

  // Pro plan check: 10 devices max
  const proUserDoc = { plan: 'premium', maxDevices: 10, deviceCount: 1 };
  assert(canAddDevice(1, proUserDoc) === true, 'Pro tier permits adding second device (1 < 10)');
  assert(canAddDevice(5, proUserDoc) === true, 'Pro tier permits adding 6th device (5 < 10)');
  assert(canAddDevice(10, proUserDoc) === false, 'Pro tier enforces 10 device maximum');

  // ── 5. Auto-Sync Lifecycle Initialization ──
  console.log('\n--- 5. Testing Auto-Sync Lifecycle Initialization ---');
  let initError = null;
  try {
    initAutoSyncLifecycle();
    initAutoSyncLifecycle(); // idempotent call
  } catch (e) {
    initError = e;
  }
  assert(initError === null, 'initAutoSyncLifecycle executes cleanly and idempotently');

  console.log('\n==================================================');
  console.log(`Auto-Sync Verification Complete: ${passed} Passed, ${failed} Failed`);
  console.log('==================================================\n');

  if (failed > 0) {
    process.exit(1);
  }
}

runTests().catch((err) => {
  console.error('Test execution failed:', err);
  process.exit(1);
});
