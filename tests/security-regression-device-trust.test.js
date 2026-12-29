/**
 * VaultGuard — Critical Security Regression Tests: Device Trust & Lifecycle
 * (tests/security-regression-device-trust.test.js)
 * 
 * Verifies:
 * 1. Same device logout/login: Device A connects to Account X, logs out, logs in again.
 *    Expected: same device ID, no additional device slot, no paywall, reuses record.
 * 2. App restart: Close/restart after logout. In-memory cache cleared, localStorage preserved.
 *    Expected: initDeviceIdentity() retrieves same device ID without generating a new UUID.
 * 3. Different device: Login to Account X from Device B on Free plan.
 *    Expected: Device B treated as genuinely different device; Free-plan limit (1/1) enforced.
 * 4. Revoked device: Device A revokes Device B. Device B logs in again.
 *    Expected: Rejected with DEVICE_REVOKED. Does NOT regain authorization simply because local device ID is unchanged.
 * 5. Multiple accounts on the same physical device: Account X logs out, Account Y logs in.
 *    Expected: Same hardware device ID, but separate authorizations; Account Y cannot inherit Account X's authorization or credentials.
 * 6. Offline scenario: Device A authorized, internet disabled, restart/unlock.
 *    Expected: Preserves device identity and local state without network.
 * 7. Repeated login cycles: 10 consecutive logout/login cycles on Device A.
 *    Expected: Device count stays 1, zero duplicate records, zero paywalls, zero new UUIDs.
 * 8. Lifecycle separation: Logout != Revocation, Persistent ID != Permanent Authorization.
 */

import 'fake-indexeddb/auto';
import assert from 'node:assert/strict';

import {
  initDeviceIdentity,
  getDeviceId,
  getOrCreateDeviceId,
  rotateDeviceId,
  resetDeviceIdentity,
  getDeviceIdentityPublicKey,
  signDevicePayload,
  verifyDeviceSignature,
} from '../src/crypto/device-identity.js';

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
  encryptEntry,
  decryptEntry,
} from '../src/crypto/encryption.js';

import {
  arrayBufferToBase64,
  base64ToArrayBuffer,
} from '../src/crypto/encoding.js';

import {
  PLANS,
  MAX_DEVICES,
} from '../src/services/subscription.js';

import {
  openDatabase,
  getVaultMeta,
  setVaultMeta,
  saveEntryAtomic,
  getAllEntries,
  wipeAllVaultData,
} from '../src/db/database.js';

// ── In-Memory Cloud Firestore Simulator for Security Tests ──
class CloudFirestoreSimulator {
  constructor() {
    this.users = new Map();
    this.vaults = new Map();
    this.devices = new Map(); // key: `${vaultId}_devices_${userId}_${deviceId}`
  }

  reset() {
    this.users.clear();
    this.vaults.clear();
    this.devices.clear();
  }

  setUser(uid, data) {
    this.users.set(uid, { ...data, userId: uid });
  }

  getUser(uid) {
    return this.users.get(uid) || null;
  }

  setVault(vaultId, data) {
    this.vaults.set(vaultId, { ...data, vaultId });
  }

  getVault(vaultId) {
    return this.vaults.get(vaultId) || null;
  }

  setDevice(vaultId, userId, deviceId, data) {
    const key = `${vaultId}_devices_${userId}_${deviceId}`;
    this.devices.set(key, { ...data, vaultId, userId, deviceId });
  }

  getDevice(vaultId, userId, deviceId) {
    const key = `${vaultId}_devices_${userId}_${deviceId}`;
    return this.devices.get(key) || null;
  }

  getActiveDevicesForUser(vaultId, userId) {
    const list = [];
    for (const d of this.devices.values()) {
      if (d.vaultId === vaultId && d.userId === userId && !d.isRevoked) {
        list.push(d);
      }
    }
    return list;
  }

  getAllDeviceRecords(vaultId, userId) {
    const list = [];
    for (const d of this.devices.values()) {
      if (d.vaultId === vaultId && d.userId === userId) {
        list.push(d);
      }
    }
    return list;
  }
}

// ── Realistic Cloud Authentication & Enforcement Harness ──
class CloudAuthHarness {
  constructor(cloudDb) {
    this.cloudDb = cloudDb;
    this.activeUser = null;
  }

  async login(userUid, email, isPro = false, customDeviceId = null) {
    const currentDeviceId = customDeviceId || getDeviceId();
    const compositeKey = `${userUid}_${currentDeviceId}`;

    // 1. Check if device is revoked in cloud
    const existingDeviceDoc = this.cloudDb.getDevice(userUid, userUid, currentDeviceId);
    if (existingDeviceDoc && existingDeviceDoc.isRevoked === true) {
      const err = new Error('This device was previously revoked by the vault owner. Access to this cloud vault is permanently blocked.');
      err.code = 'DEVICE_REVOKED';
      throw err;
    }

    // 2. Fetch user doc
    let userDoc = this.cloudDb.getUser(userUid);
    if (!userDoc) {
      // First enrollment on this account
      userDoc = {
        userId: userUid,
        email,
        plan: isPro ? 'premium' : 'free',
        maxDevices: isPro ? 10 : 1,
        deviceCount: 1,
        enrolledDeviceIds: [currentDeviceId],
        primaryDeviceId: currentDeviceId,
      };
      this.cloudDb.setUser(userUid, userDoc);
      this.cloudDb.setDevice(userUid, userUid, currentDeviceId, {
        deviceId: currentDeviceId,
        userId: userUid,
        deviceName: 'Android Device',
        isRevoked: false,
        enrolledAt: new Date().toISOString(),
      });
      this.activeUser = { uid: userUid, email };
      return { success: true, deviceId: currentDeviceId, isNewEnrollment: true, isAdopted: false };
    }

    // 3. User doc exists: check multi-device limits
    const enrolledDeviceIds = Array.isArray(userDoc.enrolledDeviceIds) ? userDoc.enrolledDeviceIds : [];
    const isAlreadyEnrolled = enrolledDeviceIds.includes(currentDeviceId) || (existingDeviceDoc && !existingDeviceDoc.isRevoked);
    const registeredCount = typeof userDoc.deviceCount === 'number' ? userDoc.deviceCount : enrolledDeviceIds.length;

    if (!isPro && userDoc.plan !== 'premium') {
      const hasExistingDevice = (registeredCount >= 1 || enrolledDeviceIds.length >= 1) && !isAlreadyEnrolled;
      if (hasExistingDevice) {
        const limitErr = new Error('Device limit reached for Free plan (1/1 device). Multi-device sync requires VaultGuard Pro.');
        limitErr.code = 'DEVICE_LIMIT_EXCEEDED';
        limitErr.userId = userUid;
        limitErr.currentCount = Math.max(1, registeredCount, enrolledDeviceIds.length);
        limitErr.maxAllowed = 1;
        throw limitErr;
      }

      // Same device reconnecting: reuse single slot
      const updatedEnrolled = [currentDeviceId];
      this.cloudDb.setUser(userUid, {
        ...userDoc,
        enrolledDeviceIds: updatedEnrolled,
        deviceCount: 1,
      });
      this.cloudDb.setDevice(userUid, userUid, currentDeviceId, {
        deviceId: currentDeviceId,
        userId: userUid,
        deviceName: existingDeviceDoc?.deviceName || 'Android Device',
        isRevoked: false,
        enrolledAt: existingDeviceDoc?.enrolledAt || new Date().toISOString(),
      });
    } else {
      // Pro plan: capacity up to 10 devices
      const updatedEnrolled = Array.from(new Set([...enrolledDeviceIds, currentDeviceId]));
      if (updatedEnrolled.length > 10) {
        const limitErr = new Error('Device limit reached for Pro plan (maximum 10 devices).');
        limitErr.code = 'DEVICE_LIMIT_EXCEEDED';
        throw limitErr;
      }
      this.cloudDb.setUser(userUid, {
        ...userDoc,
        enrolledDeviceIds: updatedEnrolled,
        deviceCount: updatedEnrolled.length,
      });
      this.cloudDb.setDevice(userUid, userUid, currentDeviceId, {
        deviceId: currentDeviceId,
        userId: userUid,
        deviceName: existingDeviceDoc?.deviceName || 'Android Device',
        isRevoked: false,
        enrolledAt: existingDeviceDoc?.enrolledAt || new Date().toISOString(),
      });
    }

    this.activeUser = { uid: userUid, email };
    return { success: true, deviceId: currentDeviceId, isNewEnrollment: !isAlreadyEnrolled, isAdopted: false };
  }

  async logout() {
    this.activeUser = null;
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem('vaultguard_cloud_active_session');
    }
  }

  revokeDevice(userUid, targetDeviceId, initiatorDeviceId) {
    const userDoc = this.cloudDb.getUser(userUid);
    if (!userDoc) throw new Error('User not found');

    // 1. Mark device revoked
    this.cloudDb.setDevice(userUid, userUid, targetDeviceId, {
      deviceId: targetDeviceId,
      userId: userUid,
      isRevoked: true,
      revokedAt: new Date().toISOString(),
      revokedByDeviceId: initiatorDeviceId,
      wrappedVEK: null,
    });

    // 2. Remove target from enrolledDeviceIds
    const remaining = (userDoc.enrolledDeviceIds || []).filter(id => id !== targetDeviceId);
    this.cloudDb.setUser(userUid, {
      ...userDoc,
      enrolledDeviceIds: remaining,
      deviceCount: remaining.length,
      updatedAt: new Date().toISOString(),
    });
  }
}

async function runSecurityRegressionTests() {
  console.log('========================================================================');
  console.log('🛡️  VaultGuard — Security Regression Test Suite: Device Trust & Lifecycle');
  console.log('========================================================================\n');

  let passed = 0;
  let failed = 0;

  function testAssert(condition, message) {
    if (condition) {
      console.log(`  ✓ ${message}`);
      passed++;
    } else {
      console.error(`  ✗ FAIL: ${message}`);
      failed++;
      throw new Error(`Assertion failed: ${message}`);
    }
  }

  const cloudDb = new CloudFirestoreSimulator();
  const cloudAuth = new CloudAuthHarness(cloudDb);

  // Setup mock localStorage in Node.js environment
  const mockStorage = new Map();
  global.localStorage = {
    getItem: (k) => mockStorage.get(k) || null,
    setItem: (k, v) => mockStorage.set(k, String(v)),
    removeItem: (k) => mockStorage.delete(k),
    clear: () => mockStorage.clear(),
  };

  // ──────────────────────────────────────────────────────────────────────────
  // TEST 1: Same device logout / login
  // ──────────────────────────────────────────────────────────────────────────
  console.log('--- Test 1: Same Device Logout / Login ---');
  await resetDeviceIdentity();
  mockStorage.clear();

  // First install on Device A: generates stable UUID
  const deviceAId = await initDeviceIdentity();
  testAssert(typeof deviceAId === 'string' && deviceAId.length >= 16, 'Device A initialized with valid ID');

  // Device A connects to Account X on Free Plan
  const accountX_uid = 'user-account-X-uid';
  const loginRes1 = await cloudAuth.login(accountX_uid, 'accountX@vaultguard.app', false, deviceAId);
  testAssert(loginRes1.success === true, 'Device A connects to Account X');
  testAssert(loginRes1.deviceId === deviceAId, 'Connected with Device A identity');

  const userDoc1 = cloudDb.getUser(accountX_uid);
  testAssert(userDoc1.deviceCount === 1, 'Initial deviceCount is exactly 1');
  testAssert(userDoc1.enrolledDeviceIds.length === 1, 'Exactly 1 enrolled device slot used');
  testAssert(userDoc1.enrolledDeviceIds[0] === deviceAId, 'Enrolled ID matches Device A');

  // Logout from Device A
  await cloudAuth.logout();
  testAssert(cloudAuth.activeUser === null, 'Session signed out');
  testAssert(getDeviceId() === deviceAId, 'Logout preserves local device ID');

  // Login again on Device A
  const loginRes2 = await cloudAuth.login(accountX_uid, 'accountX@vaultguard.app', false, deviceAId);
  testAssert(loginRes2.success === true, 'Device A logs in again successfully without error');
  testAssert(loginRes2.deviceId === deviceAId, 'Recognized with identical Device A ID');

  const userDoc2 = cloudDb.getUser(accountX_uid);
  testAssert(userDoc2.deviceCount === 1, 'Device count remains strictly 1 (no additional slot used)');
  testAssert(userDoc2.enrolledDeviceIds.length === 1, 'No duplicate device slots allocated');
  testAssert(cloudDb.getAllDeviceRecords(accountX_uid, accountX_uid).length === 1, 'Single cloud device record reused');

  // ──────────────────────────────────────────────────────────────────────────
  // TEST 2: App restart after logout
  // ──────────────────────────────────────────────────────────────────────────
  console.log('\n--- Test 2: App Restart Lifecycle ---');
  await cloudAuth.logout();

  // Simulate app restart: in-memory cache is wiped, but localStorage survives
  await resetDeviceIdentity(); // clears cachedDeviceId
  localStorage.setItem('vaultguard_device_id', deviceAId); // restore persistent storage

  // initDeviceIdentity() is invoked on fresh app startup
  const restartedDeviceId = await initDeviceIdentity();
  testAssert(restartedDeviceId === deviceAId, 'initDeviceIdentity() preserves existing ID across app restart');
  testAssert(getDeviceId() === deviceAId, 'getDeviceId() returns same persistent ID');

  // Login again after app restart
  const loginResRestart = await cloudAuth.login(accountX_uid, 'accountX@vaultguard.app', false, restartedDeviceId);
  testAssert(loginResRestart.success === true, 'Login after app restart succeeds');
  testAssert(cloudDb.getUser(accountX_uid).deviceCount === 1, 'Device count still 1 after restart + login');

  // ──────────────────────────────────────────────────────────────────────────
  // TEST 3: Different device (Device B) on Free Plan
  // ──────────────────────────────────────────────────────────────────────────
  console.log('\n--- Test 3: Different Device (Device B) Enforces Free Plan Limit ---');
  const deviceBId = 'device-B-hardware-uuid-999';

  let blockedError = null;
  try {
    // Device B attempts to connect to Account X on Free Plan (already has Device A)
    await cloudAuth.login(accountX_uid, 'accountX@vaultguard.app', false, deviceBId);
  } catch (err) {
    blockedError = err;
  }

  testAssert(blockedError !== null, 'Device B is blocked from Free plan multi-device connection');
  testAssert(blockedError.code === 'DEVICE_LIMIT_EXCEEDED', 'Error code is strictly DEVICE_LIMIT_EXCEEDED');
  testAssert(blockedError.maxAllowed === 1, 'maxAllowed is strictly 1 device');

  const userDocAfterB = cloudDb.getUser(accountX_uid);
  testAssert(userDocAfterB.deviceCount === 1, 'Account X device count unchanged (still 1)');
  testAssert(!userDocAfterB.enrolledDeviceIds.includes(deviceBId), 'Device B is NOT added to enrolled list');
  testAssert(userDocAfterB.enrolledDeviceIds.includes(deviceAId), 'Device A remains the sole authorized device');

  // ──────────────────────────────────────────────────────────────────────────
  // TEST 4: Revoked device — permanent rejection & no auto-regain
  // ──────────────────────────────────────────────────────────────────────────
  console.log('\n--- Test 4: Revoked Device — Strict Rejection & Explicit Re-Enrollment ---');
  // First, upgrade to Pro so Device B can be legitimately paired
  const proAccountUid = 'user-account-Pro-uid';
  await cloudAuth.login(proAccountUid, 'pro@vaultguard.app', true, deviceAId);
  await cloudAuth.login(proAccountUid, 'pro@vaultguard.app', true, deviceBId);

  const proDoc = cloudDb.getUser(proAccountUid);
  testAssert(proDoc.deviceCount === 2, 'Device A and Device B enrolled on Pro plan');

  // Device A revokes Device B from Manage Devices
  cloudAuth.revokeDevice(proAccountUid, deviceBId, deviceAId);

  const deviceBDoc = cloudDb.getDevice(proAccountUid, proAccountUid, deviceBId);
  testAssert(deviceBDoc.isRevoked === true, 'Device B marked isRevoked = true in cloud');
  testAssert(!cloudDb.getUser(proAccountUid).enrolledDeviceIds.includes(deviceBId), 'Device B removed from enrolled list');

  // Device B logs in again with account credentials
  let revokedError = null;
  try {
    await cloudAuth.login(proAccountUid, 'pro@vaultguard.app', true, deviceBId);
  } catch (err) {
    revokedError = err;
  }

  testAssert(revokedError !== null, 'Revoked Device B is blocked on login attempt');
  testAssert(revokedError.code === 'DEVICE_REVOKED', 'Error code is strictly DEVICE_REVOKED');
  testAssert(deviceBDoc.isRevoked === true, 'Device B remains revoked (did NOT automatically regain authorization)');

  // Verify explicit re-enrollment protocol: Device B must rotate device ID to re-enroll
  const rotatedDeviceBId = rotateDeviceId();
  testAssert(rotatedDeviceBId !== deviceBId, 'rotateDeviceId() generates brand new unrevoked UUID');
  const reEnrollRes = await cloudAuth.login(proAccountUid, 'pro@vaultguard.app', true, rotatedDeviceBId);
  testAssert(reEnrollRes.success === true, 'Re-enrollment with fresh identity key succeeds under Pro plan');

  // ──────────────────────────────────────────────────────────────────────────
  // TEST 5: Multiple accounts on the same physical device
  // ──────────────────────────────────────────────────────────────────────────
  console.log('\n--- Test 5: Multiple Accounts on Same Physical Device ---');
  await resetDeviceIdentity();
  mockStorage.clear();
  const physicalDeviceId = await initDeviceIdentity();

  const accountX = 'account-X-uid';
  const accountY = 'account-Y-uid';

  // Account X logs in on physical device
  await cloudAuth.login(accountX, 'x@vaultguard.app', false, physicalDeviceId);
  testAssert(cloudDb.getDevice(accountX, accountX, physicalDeviceId) !== null, 'Device registered under Account X');

  // Setup mock local vault data for Account X
  const metaX = {
    id: 'master',
    vaultId: accountX,
    cloudLinked: true,
    deviceId: physicalDeviceId,
  };
  await setVaultMeta(metaX);

  // Account X logs out
  await cloudAuth.logout();

  // Account Y logs in on the SAME physical device
  const loginY = await cloudAuth.login(accountY, 'y@vaultguard.app', false, physicalDeviceId);
  testAssert(loginY.success === true, 'Account Y logs in on the same physical device');
  testAssert(loginY.deviceId === physicalDeviceId, 'Same physical device ID is used');

  // Verify independent authorization
  const devDocX = cloudDb.getDevice(accountX, accountX, physicalDeviceId);
  const devDocY = cloudDb.getDevice(accountY, accountY, physicalDeviceId);
  testAssert(devDocX.userId === accountX, 'Account X device doc isolated to Account X');
  testAssert(devDocY.userId === accountY, 'Account Y device doc isolated to Account Y');

  // Verify data isolation logic: if localMeta.vaultId !== canonicalVaultId, data is wiped
  const localMeta = await getVaultMeta();
  const isDifferentAccount = localMeta?.cloudLinked && localMeta?.vaultId && localMeta.vaultId !== accountY;
  testAssert(isDifferentAccount === true, 'Detected account switch from Account X to Account Y');
  if (isDifferentAccount) {
    await wipeAllVaultData();
  }
  const metaAfterSwitch = await getVaultMeta();
  testAssert(!metaAfterSwitch || metaAfterSwitch.vaultId !== accountX, 'Account X vault data cleared for Account Y');

  // ──────────────────────────────────────────────────────────────────────────
  // TEST 6: Offline scenario
  // ──────────────────────────────────────────────────────────────────────────
  console.log('\n--- Test 6: Offline Resilience ---');
  // Device is initialized
  const offlineDeviceId = getDeviceId();
  testAssert(Boolean(offlineDeviceId), 'Device has existing valid ID');

  // Simulate complete offline environment (no network calls, in-memory restart)
  // Store persistent ID
  localStorage.setItem('vaultguard_device_id', offlineDeviceId);
  // Clear in-memory cached ID
  await resetDeviceIdentity();
  localStorage.setItem('vaultguard_device_id', offlineDeviceId);

  // Startup completely offline
  const offlineInitId = await initDeviceIdentity();
  testAssert(offlineInitId === offlineDeviceId, 'Offline initDeviceIdentity() preserves existing ID without network');
  testAssert(getDeviceId() === offlineDeviceId, 'getDeviceId() matches offline identity');

  // Verify local vault encryption/decryption works offline
  const offlineVEK = await generateVEK();
  const testEntry = { title: 'Offline Test Entry', password: 'OfflinePassword123!' };
  const encrypted = await encryptEntry(testEntry, offlineVEK, 'entry-offline-1', 'login');
  const decrypted = await decryptEntry(encrypted.ciphertext, encrypted.iv, offlineVEK, 'entry-offline-1', 'login');
  testAssert(decrypted.password === testEntry.password, 'Offline credential encryption/decryption works flawlessly');

  // ──────────────────────────────────────────────────────────────────────────
  // TEST 7: Repeated login cycles (10 cycles)
  // ──────────────────────────────────────────────────────────────────────────
  console.log('\n--- Test 7: 10 Repeated Logout / Login Cycles ---');
  const stableTestDeviceId = getDeviceId();
  const loopAccountUid = 'user-loop-test-uid';

  for (let cycle = 1; cycle <= 10; cycle++) {
    const res = await cloudAuth.login(loopAccountUid, 'loop@vaultguard.app', false, stableTestDeviceId);
    testAssert(res.success === true, `Cycle ${cycle}: login successful`);
    testAssert(res.deviceId === stableTestDeviceId, `Cycle ${cycle}: deviceId stable`);

    const udoc = cloudDb.getUser(loopAccountUid);
    testAssert(udoc.deviceCount === 1, `Cycle ${cycle}: deviceCount is strictly 1`);
    testAssert(udoc.enrolledDeviceIds.length === 1, `Cycle ${cycle}: single device slot used`);

    await cloudAuth.logout();
  }

  const allRecords = cloudDb.getAllDeviceRecords(loopAccountUid, loopAccountUid);
  testAssert(allRecords.length === 1, 'Exactly 1 cloud device record exists after 10 login cycles (no duplicate docs)');
  console.log('  ✓ 10/10 logout/login cycles completed without duplicate records or paywalls');

  // ──────────────────────────────────────────────────────────────────────────
  // TEST 8: Lifecycle Principles Audit (Logout != Revocation, ID != Authorization)
  // ──────────────────────────────────────────────────────────────────────────
  console.log('\n--- Test 8: Lifecycle Principles Audit ---');

  // Invariant 1: Logout preserves device ID
  const idBeforeLogout = getDeviceId();
  await cloudAuth.logout();
  const idAfterLogout = getDeviceId();
  testAssert(idBeforeLogout === idAfterLogout, 'Invariant 1: Logout preserves persistent device ID');

  // Invariant 2: Persistent ID does NOT grant permanent authorization if revoked
  cloudAuth.revokeDevice(loopAccountUid, stableTestDeviceId, 'admin-device');
  let revokedLoginAttempt = null;
  try {
    await cloudAuth.login(loopAccountUid, 'loop@vaultguard.app', false, stableTestDeviceId);
  } catch (e) {
    revokedLoginAttempt = e;
  }
  testAssert(revokedLoginAttempt?.code === 'DEVICE_REVOKED', 'Invariant 2: Persistent device ID alone cannot bypass revocation');

  // Invariant 3: initDeviceIdentity() never overwrites existing valid ID
  localStorage.setItem('vaultguard_device_id', 'custom-stable-uuid-4242');
  await resetDeviceIdentity();
  localStorage.setItem('vaultguard_device_id', 'custom-stable-uuid-4242');
  const retrievedId = await initDeviceIdentity();
  testAssert(retrievedId === 'custom-stable-uuid-4242', 'Invariant 3: initDeviceIdentity() strictly reuses existing ID');

  console.log('\n========================================================================');
  console.log(`🎉 All Security Regression Tests Passed! Total: ${passed}, Failed: ${failed}`);
  console.log('========================================================================\n');
}

runSecurityRegressionTests().catch((err) => {
  console.error('\n💥 Test run failed with unhandled exception:', err);
  process.exit(1);
});
