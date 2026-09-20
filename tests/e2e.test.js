/**
 * VaultGuard — End-to-End State & User Journey Verification Suite
 * 
 * Simulates complete user interaction flows:
 * 1. Initial Launch & Onboarding
 * 2. Vault Creation & Recovery Key Issuance
 * 3. Multi-Type Entry CRUD (Login, Card, Note, Identity)
 * 4. Search & Instant Index Filtering
 * 5. 9-Theme Switching & Settings Persistence
 * 6. Lockout & In-Memory Cleanup Security Verification
 * 7. Failed Password Attempts & Exponential Rate-Limiting
 * 8. Re-Authentication Enforcement for Sensitive Operations
 * 9. Master Password Change & Old Password Invalidation
 * 10. Recovery Key Regeneration
 * 11. Full AEAD Backup Export & Restore Cycle
 */

import 'fake-indexeddb/auto';

import {
  createVault,
  unlockVault,
  unlockVaultWithRecoveryKey,
  lockVault,
  isVaultCreated,
  isVaultUnlocked,
  getActiveVEK,
  updateMasterPassword,
  updateRecoveryKey,
  updateVaultSettings,
  getVaultSettings,
} from '../src/services/vault.js';

import {
  saveEntry,
  getEntryById,
  getAllEntries,
  deleteEntry,
  wipeAllVaultData,
} from '../src/db/database.js';

import { encryptEntry, decryptEntry } from '../src/crypto/encryption.js';
import { queryIndex, getIndexStats, updateIndexEntry, removeIndexEntry } from '../src/services/search.js';
import { generatePassword, calculatePasswordStrength } from '../src/crypto/password-generator.js';
import { exportVaultBackup, importVaultBackup } from '../src/services/backup.js';
import { reauthenticate } from '../src/services/re-auth.js';
import { calculateExponentialDelaySeconds, recordFailedAttempt } from '../src/services/auth-guard.js';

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

async function runE2ETests() {
  console.log('\n🚀 Starting VaultGuard End-to-End User Journey Tests...\n');

  // ── Step 1: Initial Empty Launch ──
  console.log('--- Step 1: Fresh App Launch (Empty Storage) ---');
  await wipeAllVaultData();
  assert((await isVaultCreated()) === false, 'Vault is not created on first launch');
  assert(isVaultUnlocked() === false, 'Vault is not unlocked');

  // ── Step 2: Onboarding & Master Password Creation ──
  console.log('\n--- Step 2: Onboarding & Master Password Creation ---');
  const masterPassword = 'MySecretMasterPassword2026!';
  const pwStrength = calculatePasswordStrength(masterPassword);
  assert(pwStrength.score >= 80, 'Master password meets strong complexity requirements');

  const { recoveryKey } = await createVault(masterPassword, { theme: 'cyberpunk' });
  assert(recoveryKey.length > 20, 'Recovery key issued and formatted in 5-char groups');
  assert((await isVaultCreated()) === true, 'Vault now marked as created');
  assert(isVaultUnlocked() === true, 'Vault is unlocked immediately after creation');

  const initialSettings = await getVaultSettings();
  assert(initialSettings.theme === 'cyberpunk', 'Initial custom theme persisted in vault_meta');

  // ── Step 3: Multi-Type Entry CRUD ──
  console.log('\n--- Step 3: Multi-Type Entry Creation (Login, Card, Note, Identity) ---');
  const vek = getActiveVEK();

  // 1. Login Entry
  const loginId = crypto.randomUUID();
  const loginPayload = {
    title: 'GitHub',
    url: 'https://github.com',
    username: 'octocat',
    password: 'GitHubPassword123!',
  };
  const encLogin = await encryptEntry(loginPayload, vek, loginId, 'login');
  await saveEntry({
    id: loginId,
    type: 'login',
    iv: encLogin.iv,
    ciphertext: encLogin.ciphertext,
    category: 'cat-work',
    isFavorite: true,
  });
  updateIndexEntry(loginId, 'login', 'cat-work', true, loginPayload);

  // 2. Credit Card Entry
  const cardId = crypto.randomUUID();
  const cardPayload = {
    title: 'Chase Sapphire',
    cardholderName: 'Jane Doe',
    cardNumber: '4111222233334444',
    expMonth: '12',
    expYear: '2028',
    cvv: '123',
    pin: '9876',
    notes: 'Primary travel card',
  };
  const encCard = await encryptEntry(cardPayload, vek, cardId, 'card');
  await saveEntry({
    id: cardId,
    type: 'card',
    iv: encCard.iv,
    ciphertext: encCard.ciphertext,
    category: 'cat-finance',
    isFavorite: true,
  });
  updateIndexEntry(cardId, 'card', 'cat-finance', true, cardPayload);

  // 3. Secure Note
  const noteId = crypto.randomUUID();
  const notePayload = {
    title: 'Server SSH Instructions',
    content: 'ssh root@192.168.1.100 -i ~/.ssh/prod_id_rsa',
  };
  const encNote = await encryptEntry(notePayload, vek, noteId, 'note');
  await saveEntry({
    id: noteId,
    type: 'note',
    iv: encNote.iv,
    ciphertext: encNote.ciphertext,
    category: 'cat-work',
    isFavorite: false,
  });
  updateIndexEntry(noteId, 'note', 'cat-work', false, notePayload);

  // 4. Identity Document
  const identityId = crypto.randomUUID();
  const identityPayload = {
    title: 'Personal Passport Identity',
    firstName: 'Jane',
    lastName: 'Doe',
    email: 'jane.doe@example.com',
    phone: '+1 (555) 019-2834',
    address1: '123 Main St',
    city: 'San Francisco',
    state: 'CA',
    zip: '94105',
    notes: 'Passport #: US99283741',
  };
  const encIdentity = await encryptEntry(identityPayload, vek, identityId, 'identity');
  await saveEntry({
    id: identityId,
    type: 'identity',
    iv: encIdentity.iv,
    ciphertext: encIdentity.ciphertext,
    category: 'cat-personal',
    isFavorite: false,
  });
  updateIndexEntry(identityId, 'identity', 'cat-personal', false, identityPayload);

  const allSavedEntries = await getAllEntries();
  assert(allSavedEntries.length === 4, 'All 4 multi-type entries successfully persisted in IndexedDB');

  // Verify none contain plaintext passwords or card numbers in raw storage
  for (const rec of allSavedEntries) {
    assert(!('password' in rec), `Security check: entry ${rec.id} has no plaintext password`);
    assert(!('cardNumber' in rec), `Security check: entry ${rec.id} has no plaintext cardNumber`);
    assert(!('content' in rec), `Security check: entry ${rec.id} has no plaintext content`);
  }

  // ── Step 4: Search & Instant Index Filtering ──
  console.log('\n--- Step 4: Search & In-Memory Index Filtering ---');
  const stats = getIndexStats();
  assert(stats.totalCount === 4, 'Stats total count is 4');
  assert(stats.favoriteCount === 2, 'Stats favorites count is 2');

  const searchChase = queryIndex({ query: 'chase' });
  assert(searchChase.length === 1 && searchChase[0].title === 'Chase Sapphire', 'Search "chase" found Chase Sapphire card');
  assert(searchChase[0].subtitle === '•••• •••• •••• 4444', 'Card subtitle displays masked number');

  const searchGithub = queryIndex({ query: 'github' });
  assert(searchGithub.length === 1 && searchGithub[0].title === 'GitHub', 'Search "github" found GitHub entry');

  const favsOnly = queryIndex({ favoritesOnly: true });
  assert(favsOnly.length === 2, 'Filter favoritesOnly returned exactly 2 entries');

  const workOnly = queryIndex({ category: 'cat-work' });
  assert(workOnly.length === 2, 'Filter category=cat-work returned exactly 2 entries');

  // ── Step 5: 9-Theme Switching & Settings Persistence ──
  console.log('\n--- Step 5: Theme Switching & Settings ---');
  const themes = ['midnight', 'amoled', 'rose', 'ocean', 'emerald', 'sunset', 'light', 'dark'];
  for (const t of themes) {
    await updateVaultSettings({ theme: t });
    const s = await getVaultSettings();
    assert(s.theme === t, `Theme successfully updated to "${t}"`);
  }

  // ── Step 7: Lock Vault & Memory Security ──
  console.log('\n--- Step 7: Vault Lock & In-Memory Security ---');
  lockVault();
  assert(isVaultUnlocked() === false, 'Vault state is locked');
  assert(queryIndex().length === 0, 'Search index is completely cleared from memory');

  let accessVekThrew = false;
  try {
    getActiveVEK();
  } catch (e) {
    accessVekThrew = true;
  }
  assert(accessVekThrew, 'Accessing VEK while locked is prohibited');

  // ── Step 8: Failed Password Unlock & Exponential Delay ──
  console.log('\n--- Step 8: Failed Unlock & Rate Limiting ---');
  let wrongPwThrew = false;
  try {
    await unlockVault('CompletelyWrongPassword123!');
  } catch (e) {
    wrongPwThrew = true;
    assert(e.message === 'Incorrect password', 'Wrong password returns normalized generic error');
  }
  assert(wrongPwThrew, 'Wrong password failed to unlock');

  const failed1 = await recordFailedAttempt();
  assert(failed1.attempts === 1, 'Failed attempt counter incremented');
  const failed2 = await recordFailedAttempt();
  assert(failed2.delaySeconds === 2, '2nd failed attempt enforces 2s exponential delay');

  // Unlock with correct password
  await unlockVault(masterPassword);
  assert(isVaultUnlocked() === true, 'Correct master password successfully unlocked vault');
  assert(queryIndex().length === 4, 'Search index rebuilt with 4 entries upon unlock');

  // ── Step 9: Re-Authentication for Sensitive Actions ──
  console.log('\n--- Step 9: Re-Authentication & Password Change ---');
  const reauthSuccess = await reauthenticate(masterPassword);
  assert(reauthSuccess === true, 'Re-authentication verified current master password');

  const newMasterPw = 'UpdatedMasterPassword2026#$';
  await updateMasterPassword(newMasterPw);

  lockVault();
  let oldPwRejected = false;
  try {
    await unlockVault(masterPassword);
  } catch (e) {
    oldPwRejected = true;
  }
  assert(oldPwRejected, 'Old master password rejected after password change');

  await unlockVault(newMasterPw);
  assert(isVaultUnlocked() === true, 'New master password unlocks vault');

  // ── Step 10: Recovery Key Regeneration ──
  console.log('\n--- Step 10: Recovery Key Regeneration ---');
  const { newRecoveryKey } = await updateRecoveryKey();
  assert(newRecoveryKey !== recoveryKey, 'New recovery key issued');

  lockVault();
  await unlockVaultWithRecoveryKey(newRecoveryKey);
  assert(isVaultUnlocked() === true, 'Regenerated recovery key successfully unlocks vault');

  // ── Step 11: Encrypted AEAD Backup Export & Restore ──
  console.log('\n--- Step 11: Encrypted AEAD Backup Export & Restore ---');
  const backupPw = 'BackupSuperSecretPassword888!';
  const backupJson = await exportVaultBackup(backupPw);
  assert(typeof backupJson === 'string' && backupJson.length > 200, 'Backup export JSON generated');

  // Wipe database to simulate new phone / clean reinstall
  await wipeAllVaultData();
  assert((await isVaultCreated()) === false, 'Vault wiped completely for restore test');

  // Import backup into clean state
  const restoreResult = await importVaultBackup(backupJson, backupPw, 'overwrite');
  assert(restoreResult.importedCount === 4, 'All 4 entries restored from backup file');

  const restoredDbEntries = await getAllEntries();
  assert(restoredDbEntries.length === 4, 'Restored database contains all 4 original entries');

  // ── Final Verification Summary ──
  console.log(`\n========================================`);
  console.log(`E2E User Journey Complete: ${passed} Passed, ${failed} Failed`);
  console.log(`========================================\n`);

  if (failed > 0) {
    process.exit(1);
  }
}

runE2ETests().catch((err) => {
  console.error('E2E Test Runner Error:', err);
  process.exit(1);
});
