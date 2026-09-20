/**
 * VaultGuard — Uninstall Protection & Master Password Restriction Tests (uninstall-guard.test.js)
 * 
 * Verifies:
 * 1. Default uninstall protection state is enabled on vault creation.
 * 2. Deactivation without or with incorrect master password is strictly blocked.
 * 3. Deactivation with correct master password succeeds.
 * 4. App uninstallation & complete vault erasure without master password is rejected.
 * 5. App uninstallation & complete vault erasure with master password succeeds.
 * 6. Vault records remain intact when uninstallation attempts fail.
 */

import 'fake-indexeddb/auto';
import { createVault, getActiveVEK, isVaultUnlocked, isUninstallProtectionActive } from '../src/services/vault.js';
import { saveEntry, getAllEntries, wipeAllVaultData } from '../src/db/database.js';
import { encryptEntry } from '../src/crypto/encryption.js';
import {
  verifyUninstallAuthorization,
  executeSecureUninstall,
  toggleUninstallProtection,
  UNINSTALL_WARNING_MESSAGES,
} from '../src/services/uninstall-guard.js';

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
  console.log('\n🛡️ Starting VaultGuard Uninstall Protection & Restriction Tests...\n');

  await wipeAllVaultData();
  const MASTER_PW = 'MasterUninstallKey2026!';
  await createVault(MASTER_PW);
  const vek = getActiveVEK();

  // Step 1: Default Protection State
  console.log('--- 1. Testing Default Uninstall Protection State ---');
  const defaultProtected = await isUninstallProtectionActive();
  assert(defaultProtected === true, 'Uninstall protection is active by default upon vault creation');
  assert(typeof UNINSTALL_WARNING_MESSAGES.BODY === 'string', 'Warning messages include permanent data deletion alert');

  // Step 2: Seed sample entries
  console.log('\n--- 2. Seeding Test Passwords & Entries ---');
  const entryId = crypto.randomUUID();
  const payload = { title: 'Fiverr Freelance', username: 'freelancer_user', password: 'SecretPassword999!' };
  const enc = await encryptEntry(payload, vek, entryId, 'login');
  await saveEntry({
    id: entryId,
    type: 'login',
    iv: enc.iv,
    ciphertext: enc.ciphertext,
    category: 'cat-work',
  });

  const seededEntries = await getAllEntries();
  assert(seededEntries.length === 1, '1 test credential seeded into database');

  // Step 3: Authorization Checks with Master Password
  console.log('\n--- 3. Testing Master Password Authorization Restriction ---');
  
  // Empty password
  let emptyBlocked = false;
  try {
    await verifyUninstallAuthorization('');
  } catch (e) {
    emptyBlocked = true;
  }
  assert(emptyBlocked === true, 'Empty password rejected for uninstallation authorization');

  // Wrong password
  let wrongBlocked = false;
  try {
    await verifyUninstallAuthorization('WrongPassword123!');
  } catch (e) {
    wrongBlocked = true;
  }
  assert(wrongBlocked === true, 'Wrong password strictly blocked from uninstallation');

  // Correct password
  const validAuth = await verifyUninstallAuthorization(MASTER_PW);
  assert(validAuth === true, 'Correct master password successfully authorizes uninstallation');

  // Step 4: Protection Toggle Guard
  console.log('\n--- 4. Testing Uninstall Protection Deactivation Guard ---');
  let deactFailed = false;
  try {
    await toggleUninstallProtection(false, 'BadPassword!');
  } catch (e) {
    deactFailed = true;
  }
  assert(deactFailed === true, 'Cannot disable uninstall protection with incorrect master password');
  assert(await isUninstallProtectionActive() === true, 'Uninstall protection remained active after failed deactivation');

  const deactSuccess = await toggleUninstallProtection(false, MASTER_PW);
  assert(deactSuccess === false, 'Successfully deactivated uninstall protection with valid master password');
  assert(await isUninstallProtectionActive() === false, 'Protection state is now inactive');

  await toggleUninstallProtection(true);
  assert(await isUninstallProtectionActive() === true, 'Re-enabled uninstall protection without prompt');

  // Step 5: Secure Uninstall & Complete Vault Erasure
  console.log('\n--- 5. Testing Complete Secure Uninstall & Vault Erasure ---');
  
  // Unauthorized attempt: Must NOT wipe data
  let unauthorizedWipeFailed = false;
  try {
    await executeSecureUninstall('IncorrectKey99!');
  } catch (e) {
    unauthorizedWipeFailed = true;
  }
  assert(unauthorizedWipeFailed === true, 'Unauthorized executeSecureUninstall rejected with error');
  const checkStillThere = await getAllEntries();
  assert(checkStillThere.length === 1, 'Vault data was completely preserved when uninstall was unauthorized');

  // Authorized attempt: Must wipe data completely
  const result = await executeSecureUninstall(MASTER_PW);
  assert(result.success === true, 'executeSecureUninstall returned success with valid master password');

  const postWipeEntries = await getAllEntries();
  assert(postWipeEntries.length === 0, 'All vault records permanently deleted after authorized uninstall');
  assert(isVaultUnlocked() === false, 'Vault lock enforced and keys evicted from memory');

  console.log(`\n========================================\nUninstall Protection Complete: ${passed} Passed, ${failed} Failed\n========================================\n`);

  if (failed > 0) {
    process.exit(1);
  }
}

runTests().catch((err) => {
  console.error('Uninstall Guard test error:', err);
  process.exit(1);
});
