/**
 * VaultGuard — Database & Persistence Verification Tests
 * 
 * Verifies all Phase 3 Database operations:
 * 1. IndexedDB Initialization & Schema Stores
 * 2. Vault Metadata CRUD
 * 3. Entries CRUD & ID Handling
 * 4. Categories CRUD & Default Initialization
 * 5. Multi-Store Atomic Transactions & Rollback
 * 6. Plaintext Storage Inspection (Security Requirement)
 * 7. Wipe Vault Data Cleanliness
 */

import 'fake-indexeddb/auto';
import {
  openDatabase,
  getVaultMeta,
  setVaultMeta,
  getAllEntries,
  getEntryById,
  saveEntry,
  deleteEntry,
  getAllCategories,
  saveCategory,
  deleteCategory,
  runTransaction,
  wipeAllVaultData,
  STORES,
  DEFAULT_CATEGORIES,
} from '../src/db/database.js';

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
  console.log('\n🗄️ Starting VaultGuard Database Verification Tests...\n');

  // ── Test 1: DB Initialization & Schema ──
  console.log('--- 1. Testing DB Initialization & Schema Stores ---');
  const db = await openDatabase();
  assert(db.objectStoreNames.contains('vault_meta'), 'Object store "vault_meta" exists');
  assert(db.objectStoreNames.contains('entries'), 'Object store "entries" exists');
  assert(db.objectStoreNames.contains('categories'), 'Object store "categories" exists');

  // ── Test 2: Vault Metadata CRUD ──
  console.log('\n--- 2. Testing Vault Metadata CRUD ---');
  const initialMeta = await getVaultMeta();
  assert(initialMeta === null, 'Initial vault_meta is null on empty DB');

  const testMeta = {
    vaultFormatVersion: 1,
    cryptoVersion: 1,
    salt: new Uint8Array(16).fill(1),
    encryptedVEK: new Uint8Array(40).fill(2).buffer,
    recoverySalt: new Uint8Array(16).fill(3),
    encryptedVEK_recovery: new Uint8Array(40).fill(4).buffer,
    createdAt: Date.now(),
    settings: {
      autoLockMinutes: 2,
      clipboardClearSeconds: 30,
      maxUnlockAttempts: 10,
      wipeOnMaxAttempts: false,
      theme: 'dark',
      holdToReveal: false,
    },
    failedAttempts: 0,
    lastFailedAt: 0,
  };

  await setVaultMeta(testMeta);
  const savedMeta = await getVaultMeta();
  assert(savedMeta !== null, 'Saved vault_meta retrieved');
  assert(savedMeta.id === 'master', 'Metadata record has id "master"');
  assert(savedMeta.settings.theme === 'dark', 'Settings preserved correctly');

  // ── Test 3: Entries CRUD ──
  console.log('\n--- 3. Testing Entries CRUD ---');
  const initialEntries = await getAllEntries();
  assert(initialEntries.length === 0, 'Entries list initially empty');

  const sampleEntry = {
    id: 'entry-uuid-001',
    type: 'login',
    iv: new Uint8Array(12).fill(7),
    ciphertext: new Uint8Array(64).fill(9).buffer,
    category: 'cat-social',
    isFavorite: true,
  };

  await saveEntry(sampleEntry);
  const fetchedEntry = await getEntryById('entry-uuid-001');
  assert(fetchedEntry !== null, 'Saved entry retrieved by ID');
  assert(fetchedEntry.type === 'login', 'Entry type preserved');
  assert(fetchedEntry.isFavorite === true, 'isFavorite boolean preserved');
  assert(fetchedEntry.category === 'cat-social', 'Category preserved');

  // Verify Security: Plaintext sensitive fields are NOT in the database record
  assert(!('password' in fetchedEntry), 'Security: No plaintext "password" in stored record');
  assert(!('title' in fetchedEntry), 'Security: No plaintext "title" in stored record');
  assert(!('username' in fetchedEntry), 'Security: No plaintext "username" in stored record');
  assert(!('notes' in fetchedEntry), 'Security: No plaintext "notes" in stored record');

  // Delete entry
  await deleteEntry('entry-uuid-001');
  const deletedEntry = await getEntryById('entry-uuid-001');
  assert(deletedEntry === null, 'Entry successfully deleted');

  // ── Test 4: Categories CRUD ──
  console.log('\n--- 4. Testing Categories CRUD ---');
  const categories = await getAllCategories();
  assert(categories.length === DEFAULT_CATEGORIES.length, 'Default categories initialized when empty');

  const customCat = { id: 'cat-custom-1', name: 'Crypto Wallets', icon: '🪙', color: '#f59e0b', order: 99 };
  await saveCategory(customCat);
  const updatedCategories = await getAllCategories();
  assert(updatedCategories.some((c) => c.id === 'cat-custom-1'), 'Custom category saved and retrieved');

  await deleteCategory('cat-custom-1');
  const afterDeleteCategories = await getAllCategories();
  assert(!afterDeleteCategories.some((c) => c.id === 'cat-custom-1'), 'Category deleted');

  // ── Test 5: Atomic Transactions & Rollback ──
  console.log('\n--- 5. Testing Multi-Store Atomic Transactions ---');
  let rollbackCaught = false;

  try {
    await runTransaction([STORES.VAULT_META, STORES.ENTRIES], 'readwrite', async (stores) => {
      // Modify store 1
      stores[STORES.ENTRIES].put({
        id: 'atomic-test-entry',
        type: 'note',
        iv: new Uint8Array(12),
        ciphertext: new Uint8Array(16).buffer,
        category: 'cat-work',
        isFavorite: false,
      });

      // Intentionally throw inside transaction to trigger rollback
      throw new Error('Simulated failure during atomic transaction');
    });
  } catch (err) {
    rollbackCaught = true;
  }

  assert(rollbackCaught, 'Transaction failure caught');
  const rolledBackEntry = await getEntryById('atomic-test-entry');
  assert(rolledBackEntry === null, 'Atomic transaction successfully rolled back all changes on failure');

  // ── Test 6: Wipe Vault Data ──
  console.log('\n--- 6. Testing Vault Wipe ---');
  await wipeAllVaultData();
  const metaAfterWipe = await getVaultMeta();
  const entriesAfterWipe = await getAllEntries();
  assert(metaAfterWipe === null, 'vault_meta cleared on wipe');
  assert(entriesAfterWipe.length === 0, 'entries cleared on wipe');

  // ── Test Summary ──
  console.log(`\n========================================`);
  console.log(`Database Verification Complete: ${passed} Passed, ${failed} Failed`);
  console.log(`========================================\n`);

  if (failed > 0) {
    process.exit(1);
  }
}

runTests().catch((err) => {
  console.error('Database test error:', err);
  process.exit(1);
});
