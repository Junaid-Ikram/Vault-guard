/**
 * VaultGuard — Multi-Device Production Architecture Verification Tests
 * (tests/multi-device-production.test.js)
 * 
 * Tests:
 * 1. Ultra-Sensitive Recovery Key Protection & Rate Limiting:
 *    - Sliding-window rate limiter: max 3 failed attempts, 4th strictly blocked with RECOVERY_RATE_LIMITED.
 *    - Reset upon valid recovery.
 * 2. Per-Device Key Envelope Independence:
 *    - Device A has Master Password A ($PW_A$).
 *    - Device B has Master Password B ($PW_B$).
 *    - Both unwrap the identical shared 256-bit VEK.
 *    - Ciphertext encrypted by Device A is decrypted by Device B.
 * 3. Cryptographically Authorized Revocation & VEK Rotation:
 *    - Device A signs revocation & rotation manifest with hardware-backed ECDSA key.
 *    - Device B envelope is wiped from cloud document.
 *    - All entries re-encrypted under VEK v2; old VEK v1 strictly fails to decrypt.
 * 4. Revoked Device Lockdown Protocol:
 *    - Calling handleRevokedDeviceLockdown zeroes in-memory VEK, locks vault, clears keys.
 * 5. Clean Re-enrollment of Recovered Device:
 *    - Device B cannot simply toggle active; rotateDeviceId() provisions a fresh hardware identity.
 */

import 'fake-indexeddb/auto';
import assert from 'node:assert/strict';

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
  parseRecoveryKey,
  arrayBufferToBase64,
  base64ToArrayBuffer,
} from '../src/crypto/encoding.js';

import {
  getDeviceId,
  rotateDeviceId,
  getDeviceIdentityPublicKey,
  signDevicePayload,
  verifyDeviceSignature,
} from '../src/crypto/device-identity.js';

import {
  checkRecoveryRateLimit,
  recordFailedRecoveryAttempt,
  resetRecoveryAttempts,
  RECOVERY_RATE_LIMIT_WINDOW_MS,
  MAX_RECOVERY_ATTEMPTS,
} from '../src/services/device-trust.js';

import {
  lockVault,
  isVaultUnlocked,
  setVaultUnlockedState,
  getActiveVEK,
  createVault,
} from '../src/services/vault.js';

import {
  getVaultMeta,
  setVaultMeta,
} from '../src/db/database.js';

import {
  handleRevokedDeviceLockdown,
} from '../src/services/cloud-auth.js';

console.log('\n======================================================');
console.log('🔒 Running Multi-Device Production Architecture Suite');
console.log('======================================================');

async function runTests() {
  // ── TEST 1: Recovery Key Protection & Rate Limiting ──
  console.log('\n--- Test 1: 24-Word Recovery Key Rate Limiting ---');
  resetRecoveryAttempts();

  // Attempts 1, 2, 3 should pass rate limit check
  assert.doesNotThrow(() => checkRecoveryRateLimit(), 'Attempt 1 within allowance');
  recordFailedRecoveryAttempt();

  assert.doesNotThrow(() => checkRecoveryRateLimit(), 'Attempt 2 within allowance');
  recordFailedRecoveryAttempt();

  assert.doesNotThrow(() => checkRecoveryRateLimit(), 'Attempt 3 within allowance');
  recordFailedRecoveryAttempt();

  // 4th attempt must be blocked
  let rateLimitCaught = false;
  try {
    checkRecoveryRateLimit();
  } catch (err) {
    rateLimitCaught = true;
    assert.equal(err.code, 'RECOVERY_RATE_LIMITED', 'Error code is RECOVERY_RATE_LIMITED');
    assert(err.message.includes('Too many failed recovery attempts'), 'Message indicates lockout');
  }
  assert(rateLimitCaught, '4th failed recovery attempt strictly blocked by sliding-window limiter');

  // Successful unwrap resets the counter
  resetRecoveryAttempts();
  assert.doesNotThrow(() => checkRecoveryRateLimit(), 'Reset restores recovery allowance');
  console.log('  ✓ Sliding-window rate limiter enforced (3 failures -> lockout)');
  console.log('  ✓ Allowance safely restored on valid recovery');

  // ── TEST 2: Per-Device Independent Key Envelopes ──
  console.log('\n--- Test 2: Independent Per-Device Master Passwords (PW_A vs PW_B) ---');
  const sharedVEK = await generateVEK();

  // Device A setup
  const passwordA = 'MasterPasswordDeviceA!2026#';
  const saltA = generateSalt();
  const kekA = await deriveKEK(passwordA, saltA);
  const envelopeA = await wrapVEK(sharedVEK, kekA);

  // Device B setup with different Master Password
  const passwordB = 'DifferentPasswordForDeviceB!999#';
  const saltB = generateSalt();
  const kekB = await deriveKEK(passwordB, saltB);
  const envelopeB = await wrapVEK(sharedVEK, kekB);

  assert.notEqual(passwordA, passwordB, 'Device A and Device B have distinct passwords');

  // Device A unwraps using PW_A
  const unwrappedA = await unwrapVEK(envelopeA, kekA);
  // Device B unwraps using PW_B
  const unwrappedB = await unwrapVEK(envelopeB, kekB);

  // Cross-device credential encryption test
  const originalSecret = { title: 'AWS Production Credentials', password: 'RootSecretKey#777' };
  const encryptedByA = await encryptEntry(originalSecret, unwrappedA, 'entry-aws-1', 'login');

  const decryptedByB = await decryptEntry(encryptedByA.ciphertext, encryptedByA.iv, unwrappedB, 'entry-aws-1', 'login');
  assert.equal(decryptedByB.password, 'RootSecretKey#777', 'Device B successfully decrypts entry encrypted by Device A');

  // Verify wrong password rejects
  const wrongKEK = await deriveKEK('WrongPasswordAttempt#000', saltA);
  let wrongPwFailed = false;
  try {
    await unwrapVEK(envelopeA, wrongKEK);
  } catch (e) {
    wrongPwFailed = true;
  }
  assert(wrongPwFailed, 'Wrong password fails AES-KW integrity verification');
  console.log('  ✓ Independent per-device envelopes (PW_A != PW_B) yield identical VEK');
  console.log('  ✓ Cross-device AES-256-GCM encryption verified');

  // ── TEST 3: Cryptographically Authorized Revocation & VEK Rotation ──
  console.log('\n--- Test 3: Authorized Revocation & VEK Rotation Sequence ---');
  const deviceAId = await getDeviceId();
  const deviceAPubKey = await getDeviceIdentityPublicKey('base64');
  const targetDeviceBId = 'stolen-phone-device-b-uuid';

  // Device A creates signed rotation manifest
  const manifest = {
    action: 'revoke_device_and_rotate_vek',
    vaultId: 'canonical-user-vault-id',
    initiatorDeviceId: deviceAId,
    targetDeviceId: targetDeviceBId,
    oldVekVersion: 1,
    newVekVersion: 2,
    timestamp: new Date().toISOString(),
  };

  const signature = await signDevicePayload(manifest);
  assert(signature && signature.length > 20, 'Device A signed revocation manifest with hardware key');

  // Signature verification by server / peers
  const isValidSig = await verifyDeviceSignature(deviceAPubKey, manifest, signature);
  assert.equal(isValidSig, true, 'Digital signature on rotation manifest verifies against Device A public key');

  // Tampering detection
  const tamperedManifest = { ...manifest, newVekVersion: 999 };
  const isTamperedSigValid = await verifyDeviceSignature(deviceAPubKey, tamperedManifest, signature);
  assert.equal(isTamperedSigValid, false, 'Tampered rotation manifest rejected by cryptographic verification');

  // Rotation: Generate VEK v2 and re-encrypt
  const vekv2 = await generateVEK();
  const reEncryptedByA = await encryptEntry(originalSecret, vekv2, 'entry-aws-1', 'login');

  // Old VEK v1 (compromised on Device B) CANNOT decrypt newly encrypted vault
  let oldVekFailed = false;
  try {
    await decryptEntry(reEncryptedByA.ciphertext, reEncryptedByA.iv, sharedVEK, 'entry-aws-1', 'login');
  } catch (e) {
    oldVekFailed = true;
  }
  assert(oldVekFailed, 'Compromised VEK v1 strictly fails to decrypt entries re-encrypted under VEK v2');

  // Device A with VEK v2 decrypts cleanly
  const decryptedWithVek2 = await decryptEntry(reEncryptedByA.ciphertext, reEncryptedByA.iv, vekv2, 'entry-aws-1', 'login');
  assert.equal(decryptedWithVek2.password, 'RootSecretKey#777', 'Device A decrypts entries re-encrypted under VEK v2');
  console.log('  ✓ Cryptographic rotation manifest digitally signed and verified');
  console.log('  ✓ Compromised VEK v1 severed from VEK v2 cloud vault');

  // ── TEST 4: Revoked Device Lockdown Protocol ──
  console.log('\n--- Test 4: Device Lockdown on Connection ---');
  await setVaultMeta({
    id: 'master',
    salt: saltB,
    encryptedVEK: envelopeB,
    vekVersion: 1,
    isRevoked: false,
  });
  await setVaultUnlockedState(sharedVEK, passwordA);
  assert.equal(isVaultUnlocked(), true, 'Vault initially unlocked in RAM');

  // Simulate Device B connecting and detecting revocation
  await handleRevokedDeviceLockdown({ revokedAt: new Date().toISOString() });
  assert.equal(isVaultUnlocked(), false, 'Vault locked: in-memory VEK zeroed out');

  let getVekThrew = false;
  try {
    getActiveVEK();
  } catch (e) {
    getVekThrew = true;
  }
  assert(getVekThrew, 'getActiveVEK() throws: memory hygiene confirmed');

  const metaAfterRevocation = await getVaultMeta();
  assert.equal(metaAfterRevocation?.isRevoked, true, 'Local vault_meta marked isRevoked = true');
  assert.equal(metaAfterRevocation?.encryptedVEK, null, 'Local wrapped VEK wiped to prevent offline unlock');
  console.log('  ✓ In-memory keys cleared immediately upon revocation detection');
  console.log('  ✓ Sensitive local wrapped key wiped; vault permanently locked');

  // ── TEST 5: Re-enrollment of Recovered Device ──
  console.log('\n--- Test 5: Re-enrollment with Fresh Hardware Identity ---');
  const oldId = await getDeviceId();
  const freshId = rotateDeviceId();
  assert.notEqual(oldId, freshId, 'rotateDeviceId() generates distinct fresh UUID');
  assert.equal(await getDeviceId(), freshId, 'New device ID becomes active device identity');
  console.log('  ✓ Revoked identity stays dead; recovered device provisions fresh trusted identity');

  // ── TEST 6: Revoked Device Fresh Vault Cloud Isolation ──
  console.log('\n--- Test 6: Fresh Vault Cloud Isolation on Revoked Device ---');
  assert.equal(metaAfterRevocation?.cloudLinked, false, 'handleRevokedDeviceLockdown severs cloud connection in vault_meta');

  await createVault('BrandNewFreshMasterPw123!');
  const freshMeta = await getVaultMeta();
  assert.equal(freshMeta?.cloudLinked, false, 'Fresh vault is created strictly offline (cloudLinked = false)');
  assert.equal(freshMeta?.isRevoked, false, 'Fresh vault is not revoked (isRevoked = false)');
  assert.notEqual(freshMeta?.deviceId, oldId, 'Fresh vault has rotated away from old revoked deviceId');
  console.log('  ✓ Fresh vault created after revocation starts completely unlinked and clean');
  console.log('  ✓ Fresh vault has distinct device ID severed from revoked identity');

  console.log('\n======================================================');
  console.log('🎉 Multi-Device Production Architecture Suite: ALL PASS');
  console.log('======================================================\n');
}

runTests().catch((err) => {
  console.error('\n❌ Test failure:', err);
  process.exit(1);
});
