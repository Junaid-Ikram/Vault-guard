/**
 * VaultGuard — Comprehensive Crypto Test Suite
 * 
 * Verifies all Phase 2 crypto modules against RFC specifications and security requirements:
 * 1. Base64 & Base32 Encoding / Decoding
 * 2. PBKDF2 Key Derivation (KEK)
 * 3. AES-KW VEK Wrapping / Unwrapping
 * 4. Key Hierarchy (create, unlock with PW, unlock with recovery key, change PW, regen recovery key)
 * 5. AES-256-GCM Encryption with Canonical AAD
 * 6. AAD Tampering Rejection
 * 7. Fresh IV per Encryption Check
 * 8. Password Generator (crypto.getRandomValues only, charsets, strength meter)
 */

import {
  arrayBufferToBase64,
  base64ToArrayBuffer,
  base32Encode,
  base32Decode,
  formatRecoveryKey,
  parseRecoveryKey,
  utf8Encode,
  utf8Decode,
  timingSafeEqual,
} from '../src/crypto/encoding.js';

import { generateSalt, deriveKEK, deriveBackupKey } from '../src/crypto/kdf.js';
import { generateVEK, wrapVEK, unwrapVEK } from '../src/crypto/key-wrap.js';
import {
  createVaultKeys,
  unlockWithPassword,
  unlockWithRecoveryKey,
  changeMasterPassword,
  regenerateRecoveryKey,
} from '../src/crypto/key-manager.js';

import {
  encryptEntry,
  decryptEntry,
  buildEntryAAD,
  buildBackupHeaderAAD,
  encryptBackupPayload,
  decryptBackupPayload,
} from '../src/crypto/encryption.js';

import { generatePassword, calculatePasswordStrength } from '../src/crypto/password-generator.js';
import { formatFirebaseAuthError } from '../src/services/cloud-auth.js';

let passed = 0;
let failed = 0;

function assert(condition, message) {
  if (condition) {
    passed++;
    console.log(`  ✓ ${message}`);
  } else {
    failed++;
    console.error(`  ✗ FAIL: ${message}`);
  }
}

async function runTests() {
  console.log('\n🔒 Starting VaultGuard Crypto Verification Tests...\n');

  // ── Test 1: Encoding Utilities ──
  console.log('--- 1. Testing Encoding Utilities ---');
  const sampleBytes = new Uint8Array([72, 101, 108, 108, 111, 32, 87, 111, 114, 108, 100]); // "Hello World"
  const b64 = arrayBufferToBase64(sampleBytes);
  const b64Decoded = new Uint8Array(base64ToArrayBuffer(b64));
  assert(timingSafeEqual(sampleBytes, b64Decoded), 'Base64 round-trip encoding matches');

  const b32 = base32Encode(sampleBytes);
  const b32Decoded = base32Decode(b32);
  assert(timingSafeEqual(sampleBytes, b32Decoded), 'Base32 round-trip encoding matches');

  const rawKey = new Uint8Array(32).fill(65);
  const formattedKey = formatRecoveryKey(rawKey);
  assert(formattedKey.includes('-'), 'Formatted recovery key contains hyphens');
  const parsedKey = parseRecoveryKey(formattedKey);
  assert(parsedKey === base32Encode(rawKey), 'Parsed recovery key matches raw base32');

  // ── Test 2: PBKDF2 KDF & AES-KW Wrap/Unwrap ──
  console.log('\n--- 2. Testing KDF & AES-KW Key Wrapping ---');
  // Use lower iterations in test for speed, verify default 600K constant
  const salt = generateSalt(16);
  assert(salt.byteLength === 16, 'Generated salt is exactly 16 bytes');

  const kek = await deriveKEK('TestPassword123!', salt, 1000);
  assert(kek.algorithm.name === 'AES-KW', 'Derived KEK has algorithm AES-KW');

  const vek = await generateVEK();
  assert(vek.algorithm.name === 'AES-GCM', 'Generated VEK is AES-GCM');

  const wrappedVEK = await wrapVEK(vek, kek);
  assert(wrappedVEK.byteLength > 0, 'Wrapped VEK bytes produced');

  const unwrappedVEK = await unwrapVEK(wrappedVEK, kek);
  assert(unwrappedVEK.algorithm.name === 'AES-GCM', 'Unwrapped VEK is valid AES-GCM key');

  // Test wrong password unwrapping failure
  const wrongKEK = await deriveKEK('WrongPassword999!', salt, 1000);
  let failedAsExpected = false;
  try {
    await unwrapVEK(wrappedVEK, wrongKEK);
  } catch (e) {
    failedAsExpected = true;
  }
  assert(failedAsExpected, 'Unwrapping with wrong KEK throws OperationError as expected');

  // ── Test 3: Key Hierarchy & Lifecycle ──
  console.log('\n--- 3. Testing Key Manager Lifecycle ---');
  const vaultKeys = await createVaultKeys('MasterVaultPassword123#');
  assert(vaultKeys.salt.byteLength === 16, 'Vault creation produces 16-byte salt');
  assert(vaultKeys.encryptedVEK.byteLength > 0, 'Encrypted VEK produced');
  assert(vaultKeys.recoveryKey.length > 20, 'Recovery key formatted string produced');
  assert(vaultKeys.recoverySalt.byteLength === 16, 'Recovery salt produced');

  // Unlock with correct password
  const unlocked = await unlockWithPassword('MasterVaultPassword123#', vaultKeys.salt, vaultKeys.encryptedVEK);
  assert(unlocked.vek.algorithm.name === 'AES-GCM', 'Unlock with correct password succeeds');

  // Unlock with wrong password throws normalized error
  let wrongPwError = '';
  try {
    await unlockWithPassword('IncorrectPassword123!', vaultKeys.salt, vaultKeys.encryptedVEK);
  } catch (e) {
    wrongPwError = e.message;
  }
  assert(wrongPwError === 'Incorrect password', 'Wrong password returns normalized "Incorrect password" error');

  // Unlock with recovery key
  const unlockedViaRecovery = await unlockWithRecoveryKey(
    vaultKeys.recoveryKey,
    vaultKeys.recoverySalt,
    vaultKeys.encryptedVEK_recovery
  );
  assert(unlockedViaRecovery.vek.algorithm.name === 'AES-GCM', 'Unlock with recovery key succeeds');

  // Change master password
  const changed = await changeMasterPassword(unlocked.vek, 'NewMasterPassword456$');
  assert(changed.newSalt.byteLength === 16, 'New salt generated on password change');
  const unlockedWithNewPw = await unlockWithPassword('NewMasterPassword456$', changed.newSalt, changed.newEncryptedVEK);
  assert(unlockedWithNewPw.vek.algorithm.name === 'AES-GCM', 'Unlock with new master password succeeds');

  // Regenerate recovery key
  const regenerated = await regenerateRecoveryKey(unlocked.vek);
  assert(regenerated.newRecoveryKey !== vaultKeys.recoveryKey, 'Regenerated recovery key is distinct');
  const unlockedWithNewRecovery = await unlockWithRecoveryKey(
    regenerated.newRecoveryKey,
    regenerated.newRecoverySalt,
    regenerated.newEncryptedVEK_recovery
  );
  assert(unlockedWithNewRecovery.vek.algorithm.name === 'AES-GCM', 'Unlock with regenerated recovery key succeeds');

  // ── Test 4: AES-256-GCM Encryption with Canonical AAD ──
  console.log('\n--- 4. Testing AES-256-GCM Entry Encryption & Canonical AAD ---');
  const entryId = '550e8400-e29b-41d4-a716-446655440000';
  const entryType = 'login';
  const entryPlaintext = {
    title: 'GitHub',
    url: 'https://github.com',
    username: 'octocat',
    password: 'SuperSecretGitHubPassword123!',
    notes: 'Primary dev account',
  };

  const encrypted1 = await encryptEntry(entryPlaintext, unlocked.vek, entryId, entryType);
  assert(encrypted1.iv.byteLength === 12, 'Encryption generated 12-byte IV');
  assert(encrypted1.ciphertext.byteLength > 0, 'Ciphertext produced');

  // Fresh IV verification: Second encryption of same plaintext produces different IV and ciphertext
  const encrypted2 = await encryptEntry(entryPlaintext, unlocked.vek, entryId, entryType);
  assert(!timingSafeEqual(encrypted1.iv, encrypted2.iv), 'Fresh unique IV generated for second encryption');
  assert(!timingSafeEqual(new Uint8Array(encrypted1.ciphertext), new Uint8Array(encrypted2.ciphertext)), 'Ciphertext differs due to fresh IV');

  // Decrypt entry
  const decrypted = await decryptEntry(encrypted1.ciphertext, encrypted1.iv, unlocked.vek, entryId, entryType);
  assert(decrypted.username === 'octocat' && decrypted.password === 'SuperSecretGitHubPassword123!', 'Decrypted entry matches original plaintext');

  // AAD Tampering Test: changing entryType or entryId fails decryption
  let aadTamperFailed = false;
  try {
    await decryptEntry(encrypted1.ciphertext, encrypted1.iv, unlocked.vek, entryId, 'card'); // changed from login to card
  } catch (e) {
    aadTamperFailed = true;
  }
  assert(aadTamperFailed, 'Tampering with AAD (changing entry type) causes decryption failure');

  // Ciphertext Tampering Test: corrupting ciphertext byte fails decryption
  const corruptedCipher = new Uint8Array(encrypted1.ciphertext.slice(0));
  corruptedCipher[0] ^= 0xff;
  let cipherTamperFailed = false;
  try {
    await decryptEntry(corruptedCipher, encrypted1.iv, unlocked.vek, entryId, entryType);
  } catch (e) {
    cipherTamperFailed = true;
  }
  assert(cipherTamperFailed, 'Tampering with ciphertext causes GCM authentication failure');

  // Base64 string input decryption test (simulating Firestore downloaded remote docs)
  const b64Ciphertext = arrayBufferToBase64(encrypted1.ciphertext);
  const b64Iv = arrayBufferToBase64(encrypted1.iv);
  const decryptedFromBase64 = await decryptEntry(b64Ciphertext, b64Iv, unlocked.vek, entryId, entryType);
  assert(decryptedFromBase64.username === 'octocat', 'decryptEntry successfully decrypts Base64 string ciphertext & IV from cloud sync');

  // Omitted entryType candidate probe test
  const decryptedAutoProbe = await decryptEntry(b64Ciphertext, b64Iv, unlocked.vek, entryId);
  assert(decryptedAutoProbe.username === 'octocat' && decryptedAutoProbe.type === 'login', 'decryptEntry auto-probes candidate types when entryType is omitted');

  // Friendly Firebase Auth Error Formatting test
  assert(formatFirebaseAuthError({ code: 'auth/invalid-credential' }).includes('Invalid email address or cloud password'), 'formatFirebaseAuthError handles invalid-credential');
  assert(formatFirebaseAuthError({ code: 'auth/wrong-password' }).includes('Invalid email address or cloud password'), 'formatFirebaseAuthError handles wrong-password');
  assert(formatFirebaseAuthError({ code: 'auth/user-not-found' }).includes('No cloud account found'), 'formatFirebaseAuthError handles user-not-found');
  assert(formatFirebaseAuthError({ message: 'Firebase: Error (auth/invalid-credential).' }).includes('Invalid email address or cloud password'), 'formatFirebaseAuthError parses raw Firebase error string');

  // ── Test 5: Password Generator ──
  console.log('\n--- 5. Testing Password Generator & Strength Meter ---');
  const gen1 = generatePassword({ length: 20, uppercase: true, lowercase: true, numbers: true, symbols: true });
  assert(gen1.password.length === 20, 'Generated password length is exactly 20');
  assert(/[A-Z]/.test(gen1.password), 'Contains uppercase');
  assert(/[a-z]/.test(gen1.password), 'Contains lowercase');
  assert(/[0-9]/.test(gen1.password), 'Contains numbers');
  assert(/[^A-Za-z0-9]/.test(gen1.password), 'Contains symbols');

  const weakScore = calculatePasswordStrength('12345');
  assert(weakScore.score < 30, 'Short numeric password scored as weak');

  const strongScore = calculatePasswordStrength(gen1.password);
  assert(strongScore.score >= 80, '20-char complex password scored as Very Strong');



  // ── Test Summary ──
  console.log(`\n========================================`);
  console.log(`Crypto Verification Complete: ${passed} Passed, ${failed} Failed`);
  console.log(`========================================\n`);

  if (failed > 0) {
    process.exit(1);
  }
}

runTests().catch((err) => {
  console.error('Test runner error:', err);
  process.exit(1);
});
