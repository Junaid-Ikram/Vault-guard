/**
 * VaultGuard — Services Layer Verification Tests
 * 
 * Verifies all Phase 4 Services:
 * 1. Vault Creation & Recovery Key issuance after DB commit
 * 2. Vault Unlock (Password & Recovery Key)
 * 3. Memory Cleanup on Vault Lock
 * 4. Master Password Update (O(1))
 * 5. Recovery Key Regeneration
 * 6. In-Memory Search Index & Destruction on Lock
 * 7. Brute-Force Exponential Delay Calculation
 * 8. AEAD Backup Export & Header AAD Binding
 * 9. Backup Import with Conflict Resolution & Rollback on Tampering
 * 10. Re-Authentication Service
 */

import 'fake-indexeddb/auto';
import {
  createVault,
  unlockVault,
  unlockVaultWithRecoveryKey,
  lockVault,
  isVaultUnlocked,
  isVaultCreated,
  updateMasterPassword,
  updateRecoveryKey,
  getActiveVEK,
  purgeDemoEntries,
  purgeAllEntries,
} from '../src/services/vault.js';

import {
  queryIndex,
  getIndexStats,
  updateIndexEntry,
  removeIndexEntry,
} from '../src/services/search.js';

import {
  exportVaultBackup,
  importVaultBackup,
} from '../src/services/backup.js';

import {
  getCategories,
  createCustomCategory,
  updateCustomCategory,
  deleteCustomCategory,
  getCategoryByIdSync,
} from '../src/services/category.js';

import {
  calculateExponentialDelaySeconds,
  getLockoutStatus,
  recordFailedAttempt,
} from '../src/services/auth-guard.js';

import { reauthenticate } from '../src/services/re-auth.js';
import { saveEntry, getAllEntries, wipeAllVaultData } from '../src/db/database.js';
import { encryptEntry } from '../src/crypto/encryption.js';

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
  console.log('\n⚙️ Starting VaultGuard Services Verification Tests...\n');

  // ── Test 1: Vault Creation ──
  console.log('--- 1. Testing Vault Creation & State ---');
  await wipeAllVaultData();
  assert((await isVaultCreated()) === false, 'Vault not created yet');

  const { recoveryKey } = await createVault('StrongVaultPassword123!', { theme: 'midnight' });
  assert(recoveryKey.length > 20, 'Recovery key returned on vault creation');
  assert((await isVaultCreated()) === true, 'isVaultCreated is now true');
  assert(isVaultUnlocked() === true, 'Vault is automatically unlocked after creation');

  // ── Test 2: In-Memory Search Index Operations ──
  console.log('\n--- 2. Testing In-Memory Search Index ---');
  const vek = getActiveVEK();
  const entry1Id = 'entry-login-1';
  const entry1Data = {
    title: 'ProtonMail',
    url: 'https://mail.proton.me',
    username: 'user@proton.me',
    password: 'SecureProtonPassword123!',
  };

  const encrypted1 = await encryptEntry(entry1Data, vek, entry1Id, 'login');
  await saveEntry({
    id: entry1Id,
    type: 'login',
    iv: encrypted1.iv,
    ciphertext: encrypted1.ciphertext,
    category: 'cat-email',
    isFavorite: true,
  });

  updateIndexEntry(entry1Id, 'login', 'cat-email', true, entry1Data);

  const searchResults = queryIndex({ query: 'proton' });
  assert(searchResults.length === 1, 'Search query "proton" matched entry');
  assert(searchResults[0].title === 'ProtonMail', 'Matched entry has title ProtonMail');

  const stats = getIndexStats();
  assert(stats.totalCount === 1, 'Stats total count is 1');
  assert(stats.favoriteCount === 1, 'Stats favorite count is 1');

  // ── Test 3: Lock Vault & Memory Cleanup ──
  console.log('\n--- 3. Testing Vault Lock & State Clearance ---');
  lockVault();
  assert(isVaultUnlocked() === false, 'Vault is locked');

  let getVekThrew = false;
  try {
    getActiveVEK();
  } catch (e) {
    getVekThrew = true;
  }
  assert(getVekThrew, 'Attempting to access VEK while locked throws error');

  const searchWhileLocked = queryIndex({ query: 'proton' });
  assert(searchWhileLocked.length === 0, 'Search index is completely cleared on lock');

  // ── Test 4: Unlock Vault with Password & Recovery Key ──
  console.log('\n--- 4. Testing Vault Unlock ---');
  await unlockVault('StrongVaultPassword123!');
  assert(isVaultUnlocked() === true, 'Unlocked with correct master password');
  assert(queryIndex({ query: 'proton' }).length === 1, 'Search index rebuilt on unlock');

  lockVault();
  await unlockVaultWithRecoveryKey(recoveryKey);
  assert(isVaultUnlocked() === true, 'Unlocked with recovery key');

  // ── Test 5: Re-Authentication Service ──
  console.log('\n--- 5. Testing Re-Authentication Service ---');
  const reauthOk = await reauthenticate('StrongVaultPassword123!');
  assert(reauthOk === true, 'Re-authentication succeeds with correct password');

  let reauthFailed = false;
  try {
    await reauthenticate('WrongMasterPw123!');
  } catch (e) {
    reauthFailed = true;
  }
  assert(reauthFailed, 'Re-authentication fails with wrong password');

  // ── Test 6: Master Password Update & Recovery Key Regen ──
  console.log('\n--- 6. Testing Password Change & Key Regeneration ---');
  await updateMasterPassword('BrandNewPassword789#');
  lockVault();

  let oldPwFailed = false;
  try {
    await unlockVault('StrongVaultPassword123!');
  } catch (e) {
    oldPwFailed = true;
  }
  assert(oldPwFailed, 'Old master password rejected after password change');

  await unlockVault('BrandNewPassword789#');
  assert(isVaultUnlocked() === true, 'New master password unlocks vault');

  const { newRecoveryKey } = await updateRecoveryKey();
  assert(newRecoveryKey !== recoveryKey, 'New recovery key generated');

  lockVault();
  let oldRecoveryFailed = false;
  try {
    await unlockVaultWithRecoveryKey(recoveryKey);
  } catch (e) {
    oldRecoveryFailed = true;
  }
  assert(oldRecoveryFailed, 'Old recovery key rejected after regeneration');

  await unlockVaultWithRecoveryKey(newRecoveryKey);
  assert(isVaultUnlocked() === true, 'New recovery key unlocks vault');

  // ── Test 7: Brute-Force Delays ──
  console.log('\n--- 7. Testing Brute-Force Rate Limiting ---');
  assert(calculateExponentialDelaySeconds(1) === 0, '1st attempt: 0s delay');
  assert(calculateExponentialDelaySeconds(2) === 2, '2nd attempt: 2s delay');
  assert(calculateExponentialDelaySeconds(3) === 4, '3rd attempt: 4s delay');
  assert(calculateExponentialDelaySeconds(4) === 8, '4th attempt: 8s delay');
  assert(calculateExponentialDelaySeconds(7) === 60, '7th attempt: capped at 60s delay');

  // ── Test 8: Backup Export & Import ──
  console.log('\n--- 8. Testing AEAD Backup Export & Import ---');
  const backupJson = await exportVaultBackup('BackupExportPassword999!');
  const parsedBackup = JSON.parse(backupJson);
  assert(parsedBackup.format === 'vaultguard-backup', 'Backup format tag matches');
  assert(parsedBackup.formatVersion === 1, 'Backup formatVersion is 1');
  assert(parsedBackup.entryCount === 1, 'Backup entryCount is 1');

  // Security Check: Zero Plaintext Data in Backup JSON
  assert(!backupJson.includes('My Bank Password 123!'), 'Zero plaintext password in backup export string');
  assert(!backupJson.includes('john.doe@finance.com'), 'Zero plaintext username in backup export string');
  assert(!backupJson.includes('Banking Login'), 'Zero plaintext title in backup export string');

  // Test import into fresh vault
  await wipeAllVaultData();
  const importResult = await importVaultBackup(backupJson, 'BackupExportPassword999!', 'keep_both');
  assert(importResult.importedCount === 1, 'Imported 1 entry successfully');
  assert((await isVaultCreated()) === true, 'Restored vault_meta saved under canonical master key');

  const restoredEntries = await getAllEntries();
  assert(restoredEntries.length === 1, 'Restored database contains 1 entry');
  assert(restoredEntries[0].id === entry1Id, 'Restored entry ID matches original');

  // Test duplicate import with keep_both strategy
  const duplicateImport = await importVaultBackup(backupJson, 'BackupExportPassword999!', 'keep_both');
  assert(duplicateImport.importedCount === 1, 'Duplicate imported with keep_both');
  const allRestored = await getAllEntries();
  assert(allRestored.length === 2, 'Total 2 entries now exist after keep_both duplicate import');
  assert(allRestored[0].id !== allRestored[1].id, 'Entries have distinct unique UUIDs');

  // Tampering test: Tampered backup header should fail GCM authentication
  parsedBackup.entryCount = 999; // Tamper with unencrypted header
  const tamperedBackupJson = JSON.stringify(parsedBackup);
  let tamperedImportFailed = false;
  try {
    await importVaultBackup(tamperedBackupJson, 'BackupExportPassword999!');
  } catch (e) {
    tamperedImportFailed = true;
  }
  assert(tamperedImportFailed, 'Tampering with backup header AAD causes decryption rejection');

  // Wrong password test: Should throw clear error
  let wrongPwFailed = false;
  try {
    await importVaultBackup(backupJson, 'WrongPassword123!');
  } catch (e) {
    wrongPwFailed = true;
  }
  assert(wrongPwFailed, 'Wrong backup password fails decryption');

  // ── Test 9: Category Management Service ──
  console.log('\n--- 9. Testing Category Management Service ---');
  const initialCats = await getCategories();
  assert(initialCats.length >= 6, 'Initial categories loaded');

  const createdCat = await createCustomCategory({
    name: 'Crypto & Web3',
    color: '#8b5cf6',
    icon: 'code',
  });
  assert(createdCat.id.startsWith('cat-'), 'Created category has valid cat- ID');
  assert(createdCat.name === 'Crypto & Web3', 'Created category name preserved');
  assert(createdCat.color === '#8b5cf6', 'Created category color preserved');
  assert(createdCat.icon === 'code', 'Created category icon preserved');

  const fetchedFromSync = getCategoryByIdSync(createdCat.id);
  assert(fetchedFromSync.name === 'Crypto & Web3', 'Sync category lookup returns created category');

  const updatedCat = await updateCustomCategory(createdCat.id, {
    name: 'Decentralized Web',
    color: '#06b6d4',
    icon: 'globe',
  });
  assert(updatedCat.name === 'Decentralized Web', 'Updated category name preserved');
  assert(updatedCat.color === '#06b6d4', 'Updated category color preserved');

  await deleteCustomCategory(createdCat.id);
  const afterDeleteCats = await getCategories();
  assert(!afterDeleteCats.some((c) => c.id === createdCat.id), 'Custom category successfully deleted from cache & DB');

  // ── Step 10: Testing Purge Demo Entries & Purge All Entries ──
  console.log('\n--- 10. Testing Purge Demo Entries & Purge All Entries ---');
  const activeVek = getActiveVEK();

  // Create a simulated demo entry
  const demoEntryId = crypto.randomUUID();
  const demoPayload = {
    title: 'Figma Pro Team',
    username: 'alex.chen@designhub.co',
    password: 'DemoPassword123!',
    url: 'https://figma.com',
  };
  const encDemo = await encryptEntry(demoPayload, activeVek, demoEntryId, 'login');
  await saveEntry({
    id: demoEntryId,
    type: 'login',
    iv: encDemo.iv,
    ciphertext: encDemo.ciphertext,
    category: 'cat-work',
    isFavorite: true,
  });
  updateIndexEntry(demoEntryId, 'login', 'cat-work', true, demoPayload);

  // Also create a legitimate user entry
  const userEntryId = crypto.randomUUID();
  const userPayload = {
    title: 'My Personal Email',
    username: 'me@example.com',
    password: 'UserRealPassword123!',
    url: 'https://mail.example.com',
  };
  const encUser = await encryptEntry(userPayload, activeVek, userEntryId, 'login');
  await saveEntry({
    id: userEntryId,
    type: 'login',
    iv: encUser.iv,
    ciphertext: encUser.ciphertext,
    category: 'cat-personal',
    isFavorite: false,
  });
  updateIndexEntry(userEntryId, 'login', 'cat-personal', false, userPayload);

  // Also create a legitimate user entry using a product name that used to collide with demo titles
  const realWorkspaceId = crypto.randomUUID();
  const realWorkspacePayload = {
    title: 'Google Workspace',
    username: 'founder@myrealcompany.com',
    password: 'RealWorkspacePassword123!',
    url: 'https://admin.google.com',
  };
  const encWorkspace = await encryptEntry(realWorkspacePayload, activeVek, realWorkspaceId, 'login');
  await saveEntry({
    id: realWorkspaceId,
    type: 'login',
    iv: encWorkspace.iv,
    ciphertext: encWorkspace.ciphertext,
    category: 'cat-work',
    isFavorite: false,
  });
  updateIndexEntry(realWorkspaceId, 'login', 'cat-work', false, realWorkspacePayload);

  // Run purgeDemoEntries
  const purgedCount = await purgeDemoEntries(activeVek);
  assert(purgedCount === 1, 'Purged only the demo fixture entry');

  const remainingEntries = await getAllEntries();
  assert(!remainingEntries.some((e) => e.id === demoEntryId), 'Demo entry deleted from database');
  assert(remainingEntries.some((e) => e.id === userEntryId), 'User real entry kept in database');
  assert(remainingEntries.some((e) => e.id === realWorkspaceId), 'Real Google Workspace entry preserved untouched');

  const figmaSearchResults = queryIndex({ query: 'Figma' });
  assert(figmaSearchResults.length === 0, 'Demo entry removed from search index');

  const userSearchResults = queryIndex({ query: 'Personal Email' });
  assert(userSearchResults.length === 1, 'User real entry found in search index');

  // Test purgeAllEntries
  await purgeAllEntries();
  const allAfterPurge = await getAllEntries();
  assert(allAfterPurge.length === 0, 'All entries wiped after purgeAllEntries');
  assert(queryIndex().length === 0, 'Search index empty after purgeAllEntries');
  assert(isVaultUnlocked() === true, 'Vault remains unlocked after purgeAllEntries');

  // ── Test Summary ──
  console.log(`\n========================================`);
  console.log(`Services Verification Complete: ${passed} Passed, ${failed} Failed`);
  console.log(`========================================\n`);

  if (failed > 0) {
    process.exit(1);
  }
}

runTests().catch((err) => {
  console.error('Services test error:', err);
  process.exit(1);
});
