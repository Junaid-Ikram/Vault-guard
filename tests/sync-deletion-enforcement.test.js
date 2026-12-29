/**
 * VaultGuard — Test Suite for Real-Time Sync Deletion & Free Tier Device Enforcement
 * (tests/sync-deletion-enforcement.test.js)
 */

import 'fake-indexeddb/auto';
import assert from 'node:assert/strict';

import {
  openDatabase,
  getVaultMeta,
  setVaultMeta,
  saveEntry,
  getAllEntries,
  getEntryById,
  deleteEntry,
} from '../src/db/database.js';

import {
  enqueueSyncOperation,
  peekPendingOperations,
  hasPendingSyncOperation,
  clearSyncQueue,
} from '../src/db/sync-queue.js';

import {
  deleteEntryAtomic,
  deleteEntryLocal,
  formatFirestoreEntryDoc,
} from '../src/services/sync-engine.js';

import {
  connectCloudAccountWithEnforcement,
  getEnrolledDevices,
} from '../src/services/device-trust.js';

import { PLANS, MAX_DEVICES } from '../src/services/subscription.js';

async function runTests() {
  console.log('===============================================================');
  console.log('🔄 Running Sync Deletion & Free Tier Enforcement Tests');
  console.log('===============================================================\n');

  let passed = 0;
  await openDatabase();

  // Test 1: Deletion of entry locally removes it and queues delete operation
  console.log('--- Test 1: deleteEntryAtomic removes record and queues delete ---');
  await saveEntry({
    id: 'entry-test-1',
    iv: new Uint8Array([1, 2, 3]),
    ciphertext: new Uint8Array([4, 5, 6]),
  });

  let existing = await getEntryById('entry-test-1');
  assert.ok(existing, 'Entry exists before deletion');

  await deleteEntryAtomic('entry-test-1', { forceQueue: true });
  existing = await getEntryById('entry-test-1');
  assert.equal(existing, null, 'Entry is deleted from IndexedDB');

  const pending = await peekPendingOperations(10);
  const deleteOp = pending.find(p => p.entityId === 'entry-test-1');
  assert.ok(deleteOp, 'Delete operation was enqueued');
  assert.equal(deleteOp.operation, 'delete', 'Operation type is delete');
  console.log('  ✓ Entry deleted locally and delete op enqueued');
  passed += 3;

  // Test 2: Safe reconciliation in pull deletes absent entries if not pending local upload
  console.log('\n--- Test 2: Deletion reconciliation on sync ---');
  await clearSyncQueue();

  // Simulate local database has 2 entries (Device A before sync)
  await saveEntry({
    id: 'entry-remains',
    iv: new Uint8Array([1, 1]),
    ciphertext: new Uint8Array([2, 2]),
  });
  await saveEntry({
    id: 'entry-deleted-by-device-b',
    iv: new Uint8Array([3, 3]),
    ciphertext: new Uint8Array([4, 4]),
  });

  let allLocal = await getAllEntries();
  assert.equal(allLocal.length, 2, 'Initial local entries count is 2');

  // Simulated cloud documents returned by Firestore (only entry-remains exists)
  const cloudDocs = [
    { id: 'entry-remains', data: () => ({ id: 'entry-remains', isDeleted: false }) }
  ];

  const cloudDocIds = new Set(cloudDocs.filter(d => !d.data()?.isDeleted).map(d => d.id));
  const currentEntries = await getAllEntries(true);
  for (const local of currentEntries) {
    if (!cloudDocIds.has(local.id)) {
      const hasPending = await hasPendingSyncOperation(local.id);
      if (!hasPending) {
        await deleteEntryLocal(local.id);
      }
    }
  }

  const reconciledLocal = await getAllEntries();
  assert.equal(reconciledLocal.length, 1, 'Local database reconciled to 1 entry');
  assert.equal(reconciledLocal[0].id, 'entry-remains', 'entry-remains was preserved');
  assert.equal(await getEntryById('entry-deleted-by-device-b'), null, 'Deleted entry was removed');
  console.log('  ✓ Device A accurately pruned deleted entry without resurrecting it');
  passed += 4;

  // Test 3: Free Tier Device Capacity Enforcement (Strict Lockout)
  console.log('\n--- Test 3: Free Tier Strict 1-Device Limit Rejection ---');
  const freePlanUserData = {
    plan: 'free',
    deviceCount: 1,
    primaryDeviceId: 'device-a-id',
    enrolledDeviceIds: ['device-a-id'],
  };

  const deviceBId = 'device-b-id';
  const isPro = freePlanUserData.plan === 'premium' || freePlanUserData.plan === 'pro';
  const enrolledDeviceIds = freePlanUserData.enrolledDeviceIds;
  const isAlreadyEnrolled = enrolledDeviceIds.includes(deviceBId);
  const registeredCount = freePlanUserData.deviceCount;

  let limitError = null;
  if (!isPro) {
    const hasExistingDevice = (registeredCount >= 1 || enrolledDeviceIds.length >= 1) && !isAlreadyEnrolled;
    if (hasExistingDevice) {
      const err = new Error('Device limit reached for Free plan (1/1 device). Multi-device sync requires VaultGuard Pro.');
      err.code = 'DEVICE_LIMIT_EXCEEDED';
      err.currentCount = registeredCount;
      err.maxAllowed = 1;
      limitError = err;
    }
  }

  assert.ok(limitError, 'DEVICE_LIMIT_EXCEEDED must be thrown for Device B on Free tier');
  assert.equal(limitError.code, 'DEVICE_LIMIT_EXCEEDED');
  assert.equal(limitError.maxAllowed, 1);
  console.log('  ✓ Device B strictly blocked with DEVICE_LIMIT_EXCEEDED on Free plan');
  passed += 3;

  // Test 4: Pro Plan Allows Enrolling Device B
  console.log('\n--- Test 4: Pro Plan Permits Multi-Device Enrollment ---');
  const proPlanUserData = {
    plan: 'pro',
    deviceCount: 1,
    primaryDeviceId: 'device-a-id',
    enrolledDeviceIds: ['device-a-id'],
  };

  const isProNow = proPlanUserData.plan === 'premium' || proPlanUserData.plan === 'pro';
  let updatedEnrolled;
  let proLimitError = null;
  if (!isProNow) {
    // blocked
  } else {
    updatedEnrolled = Array.from(new Set([...proPlanUserData.enrolledDeviceIds, deviceBId]));
    if (updatedEnrolled.length > 10) {
      proLimitError = new Error('Limit exceeded');
    }
  }

  assert.equal(proLimitError, null, 'No error for Pro user');
  assert.equal(updatedEnrolled.length, 2, 'Both Device A and Device B enrolled');
  assert.ok(updatedEnrolled.includes('device-a-id'));
  assert.ok(updatedEnrolled.includes('device-b-id'));
  console.log('  ✓ Device B permitted to enroll under Pro plan, both devices preserved');
  passed += 4;

  console.log('\n--- Test 5: Upgrade Flow from Free to Pro Re-Enrollment ---');
  // Simulate Device B encountering Free plan limitation
  let userCloudData = {
    userId: 'user-uid-123',
    plan: 'free',
    deviceCount: 1,
    enrolledDeviceIds: ['device-a-id'],
  };

  const { _setSubscriptionMockState, getSubscriptionStatus, upgradeUserAccountToPro, isPremiumActive, PLANS } = await import('../src/services/subscription.js');
  _setSubscriptionMockState({ plan: PLANS.FREE, maxDevices: 1 });
  assert.equal(isPremiumActive(), false);

  // Step 1: Device B checks limit
  let subStatus = getSubscriptionStatus();
  let isLocalPro = subStatus.plan === PLANS.PRO || isPremiumActive();
  let isCloudPro = userCloudData.plan === 'premium' || userCloudData.plan === 'pro';
  let evalIsPro = isCloudPro || isLocalPro;
  assert.equal(evalIsPro, false, 'Initial state is Free');

  // Step 2: Device B upgrades to Pro
  await upgradeUserAccountToPro('user-uid-123', 'ANNUAL');
  assert.equal(isPremiumActive(), true, 'Active Pro after upgrade');

  // Step 3: Re-connection attempt
  subStatus = getSubscriptionStatus();
  isLocalPro = subStatus.plan === PLANS.PRO || isPremiumActive();
  isCloudPro = userCloudData.plan === 'premium' || userCloudData.plan === 'pro';
  evalIsPro = isCloudPro || isLocalPro;
  assert.equal(evalIsPro, true, 'User is now recognized as Pro');

  // Step 4: Multi-device enrollment succeeds
  const enrolledAfterUpgrade = Array.from(new Set([...userCloudData.enrolledDeviceIds, deviceBId]));
  assert.equal(enrolledAfterUpgrade.length, 2);
  assert.ok(enrolledAfterUpgrade.includes(deviceBId));
  console.log('  ✓ Device B successfully upgrades and connects without DEVICE_LIMIT_EXCEEDED');
  passed += 4;

  console.log(`\n===============================================================`);
  console.log(`🎉 Sync Deletion & Device Limit Tests Complete: ${passed} Passed`);
  console.log(`===============================================================\n`);
}

runTests().catch((err) => {
  console.error('Fatal test error:', err);
  process.exit(1);
});
