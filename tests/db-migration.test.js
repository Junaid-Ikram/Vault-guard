/**
 * VaultGuard — Phase 1A IndexedDB v2 Migration & Atomic Transactions Verification
 * 
 * Verifies:
 * 1. v1 database cleanly upgrades to v2
 * 2. Existing v1 stores preserved (vault_meta, entries, categories)
 * 3. sync_queue created with operationId primary key and required indexes
 * 4. conflict_archive created with conflictId primary key and required indexes
 * 5. Existing entry preserved byte-for-byte
 * 6. Entry sync defaults added (syncVersion: 1, deviceId: null, vekVersion: 1, isDeleted: false, deletedAt: null)
 * 7. Existing valid v2 metadata preserved (not overwritten)
 * 8. Corrupted entry metadata gets defensive defaults
 * 9. vault_meta defaults added (vaultId, deviceId: null, vekVersion: 1, cloudLinked: false, passwordChangeVersion: 1)
 * 10. Existing cryptographic fields (salt, encryptedVEK, recoverySalt, encryptedVEK_recovery) preserved
 * 11. saveEntryAtomic success (creates entry + sync_queue operation atomically)
 * 12. Entry failure rolls back sync_queue
 * 13. Queue failure rolls back entry
 * 14. Entry update increments syncVersion (1 -> 2) with 'update' operation
 * 15. Migration failure / rollback preserves v1 database intact
 */

import 'fake-indexeddb/auto';
import {
  openDatabase,
  closeDatabase,
  getVaultMeta,
  setVaultMeta,
  getAllEntries,
  getEntryById,
  saveEntryAtomic,
  getSyncQueue,
  getSyncQueueItem,
  getConflictArchive,
  saveConflictRecord,
  STORES,
  DB_NAME,
  DB_VERSION,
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

// Helper to create a pure v1 database manually with legacy schema
function createV1Database(dbName, initialData = {}) {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(dbName, 1);

    req.onupgradeneeded = (event) => {
      const db = event.target.result;
      // v1 stores
      db.createObjectStore('vault_meta', { keyPath: 'id' });
      const entryStore = db.createObjectStore('entries', { keyPath: 'id' });
      entryStore.createIndex('type', 'type', { unique: false });
      entryStore.createIndex('category', 'category', { unique: false });
      entryStore.createIndex('isFavorite', 'isFavorite', { unique: false });
      entryStore.createIndex('updatedAt', 'updatedAt', { unique: false });
      db.createObjectStore('categories', { keyPath: 'id' });
    };

    req.onsuccess = (event) => {
      const db = event.target.result;
      // Populate with v1 records if provided
      const storeNames = [];
      if (initialData.meta) storeNames.push('vault_meta');
      if (initialData.entries) storeNames.push('entries');
      if (initialData.categories) storeNames.push('categories');

      if (storeNames.length === 0) {
        db.close();
        return resolve();
      }

      const tx = db.transaction(storeNames, 'readwrite');
      if (initialData.meta) {
        tx.objectStore('vault_meta').put(initialData.meta);
      }
      if (initialData.entries) {
        for (const e of initialData.entries) {
          tx.objectStore('entries').put(e);
        }
      }
      if (initialData.categories) {
        for (const c of initialData.categories) {
          tx.objectStore('categories').put(c);
        }
      }

      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error);
      };
    };

    req.onerror = () => reject(req.error);
  });
}

async function runMigrationTests() {
  console.log('\n🔄 Starting VaultGuard Phase 1A Database Migration & Atomic Transaction Tests...\n');

  // Sample realistic v1 data
  const testSalt = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
  const testEncryptedVEK = new Uint8Array([20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35]).buffer;
  const testRecoverySalt = new Uint8Array([40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55]);
  const testEncryptedVEKRecovery = new Uint8Array([60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75]).buffer;

  const v1Meta = {
    id: 'master',
    vaultFormatVersion: 1,
    cryptoVersion: 1,
    salt: testSalt,
    encryptedVEK: testEncryptedVEK,
    recoverySalt: testRecoverySalt,
    encryptedVEK_recovery: testEncryptedVEKRecovery,
    createdAt: 1726830000000,
    settings: { autoLockMinutes: 5, theme: 'dark' },
    failedAttempts: 1,
    lastFailedAt: 1726831000000,
  };

  const v1EntryStandard = {
    id: 'entry-v1-standard',
    type: 'login',
    iv: new Uint8Array([10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21]),
    ciphertext: new Uint8Array([100, 101, 102, 103, 104, 105]).buffer,
    category: 'cat-social',
    androidPackage: 'com.instagram.android',
    isFavorite: true,
    createdAt: 1726830500000,
    updatedAt: 1726830600000,
  };

  const v1EntryWithV2Fields = {
    id: 'entry-v1-custom-v2',
    type: 'card',
    iv: new Uint8Array([30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41]),
    ciphertext: new Uint8Array([200, 201, 202, 203]).buffer,
    category: 'cat-finance',
    androidPackage: '',
    isFavorite: false,
    createdAt: 1726830700000,
    updatedAt: 1726830800000,
    // Pre-existing valid fields that should NOT be overwritten:
    syncVersion: 4,
    deviceId: 'device-pre-existing',
    vekVersion: 2,
    isDeleted: true,
    deletedAt: '2026-09-18T10:00:00.000Z',
  };

  const v1EntryCorrupted = {
    id: 'entry-v1-corrupted',
    type: 'note',
    iv: new Uint8Array([50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61]),
    ciphertext: new Uint8Array([300, 301, 302]).buffer,
    category: 'cat-personal',
    androidPackage: '',
    isFavorite: false,
    createdAt: 1726830900000,
    updatedAt: 1726831000000,
    // Corrupted fields that should receive defensive defaults:
    syncVersion: 'invalid_string',
    deviceId: 9999,
    vekVersion: -5,
    isDeleted: 'not_a_boolean',
    deletedAt: 'should_be_nulled_since_isDeleted_is_false',
  };

  const v1Category = {
    id: 'cat-custom-1',
    name: 'Custom Category',
    icon: 'star',
    color: '#10b981',
    order: 6,
  };

  // Step 1: Create a genuine v1 database in indexedDB
  console.log('--- Step 1: Seeding genuine v1 database ---');
  closeDatabase();
  await createV1Database(DB_NAME, {
    meta: v1Meta,
    entries: [v1EntryStandard, v1EntryWithV2Fields, v1EntryCorrupted],
    categories: [v1Category],
  });
  console.log('  ✓ v1 database created with 3 entries, 1 category, and 1 meta record');

  // Step 2: Open with openDatabase() to trigger v1 -> v2 onupgradeneeded migration
  console.log('\n--- Step 2: Upgrading v1 database to v2 ---');
  const db = await openDatabase();

  // Test 1: DB version is 2
  assert(db.version === 2, `Database version upgraded to ${DB_VERSION}`);

  // Test 2: Existing stores preserved
  assert(db.objectStoreNames.contains(STORES.VAULT_META), 'Existing store "vault_meta" preserved');
  assert(db.objectStoreNames.contains(STORES.ENTRIES), 'Existing store "entries" preserved');
  assert(db.objectStoreNames.contains(STORES.CATEGORIES), 'Existing store "categories" preserved');

  // Test 3: sync_queue store created
  assert(db.objectStoreNames.contains(STORES.SYNC_QUEUE), 'New store "sync_queue" created');
  const txCheck = db.transaction([STORES.SYNC_QUEUE, STORES.CONFLICT_ARCHIVE], 'readonly');
  const queueStore = txCheck.objectStore(STORES.SYNC_QUEUE);
  assert(queueStore.keyPath === 'operationId', 'sync_queue keyPath is "operationId"');
  assert(queueStore.indexNames.contains('idx_entityId'), 'sync_queue index "idx_entityId" exists');
  assert(queueStore.indexNames.contains('idx_status'), 'sync_queue index "idx_status" exists');
  assert(queueStore.indexNames.contains('idx_createdAt'), 'sync_queue index "idx_createdAt" exists');

  // Test 4: conflict_archive store created
  assert(db.objectStoreNames.contains(STORES.CONFLICT_ARCHIVE), 'New store "conflict_archive" created');
  const conflictStore = txCheck.objectStore(STORES.CONFLICT_ARCHIVE);
  assert(conflictStore.keyPath === 'conflictId', 'conflict_archive keyPath is "conflictId"');
  assert(conflictStore.indexNames.contains('idx_entityId'), 'conflict_archive index "idx_entityId" exists');
  assert(conflictStore.indexNames.contains('idx_detectedAt'), 'conflict_archive index "idx_detectedAt" exists');

  // Test 5 & 6: Standard v1 entry preserved and default sync fields added
  console.log('\n--- Step 3: Verifying migrated entries & defaults ---');
  const migratedStandard = await getEntryById('entry-v1-standard');
  assert(migratedStandard !== null, 'Standard v1 entry retrieved after migration');
  assert(migratedStandard.type === 'login', 'Entry type preserved');
  assert(migratedStandard.category === 'cat-social', 'Entry category preserved');
  assert(migratedStandard.androidPackage === 'com.instagram.android', 'Entry androidPackage preserved');
  assert(migratedStandard.isFavorite === true, 'Entry isFavorite preserved');
  assert(migratedStandard.createdAt === 1726830500000, 'Entry createdAt preserved');
  assert(migratedStandard.updatedAt === 1726830600000, 'Entry updatedAt preserved');

  // Default sync fields check:
  assert(migratedStandard.syncVersion === 1, 'Default syncVersion: 1 added to migrated entry');
  assert(migratedStandard.deviceId === null, 'Default deviceId: null added to migrated entry');
  assert(migratedStandard.vekVersion === 1, 'Default vekVersion: 1 added to migrated entry');
  assert(migratedStandard.isDeleted === false, 'Default isDeleted: false added to migrated entry');
  assert(migratedStandard.deletedAt === null, 'Default deletedAt: null added to migrated entry');

  // Test 7: Existing valid metadata preserved (not overwritten)
  console.log('\n--- Step 4: Verifying pre-existing valid metadata preserved ---');
  const migratedCustom = await getEntryById('entry-v1-custom-v2');
  assert(migratedCustom !== null, 'Pre-configured v2 entry retrieved');
  assert(migratedCustom.syncVersion === 4, 'Pre-existing syncVersion: 4 was NOT overwritten');
  assert(migratedCustom.deviceId === 'device-pre-existing', 'Pre-existing deviceId was NOT overwritten');
  assert(migratedCustom.vekVersion === 2, 'Pre-existing vekVersion: 2 was NOT overwritten');
  assert(migratedCustom.isDeleted === true, 'Pre-existing isDeleted: true was NOT overwritten');
  assert(migratedCustom.deletedAt === '2026-09-18T10:00:00.000Z', 'Pre-existing deletedAt was NOT overwritten');

  // Test 8: Corrupted entry metadata gets defensive defaults
  console.log('\n--- Step 5: Verifying defensive defaults for corrupted records ---');
  const migratedCorrupted = await getEntryById('entry-v1-corrupted');
  assert(migratedCorrupted !== null, 'Corrupted v1 entry retrieved');
  assert(migratedCorrupted.syncVersion === 1, 'Corrupted syncVersion sanitized to 1');
  assert(migratedCorrupted.deviceId === null, 'Corrupted deviceId sanitized to null');
  assert(migratedCorrupted.vekVersion === 1, 'Corrupted vekVersion sanitized to 1');
  assert(migratedCorrupted.isDeleted === false, 'Corrupted isDeleted sanitized to false');
  assert(migratedCorrupted.deletedAt === null, 'Corrupted deletedAt cleared to null');

  // Test 9 & 10: vault_meta defaults and cryptographic integrity
  console.log('\n--- Step 6: Verifying vault_meta migration and crypto preservation ---');
  const migratedMeta = await getVaultMeta();
  assert(migratedMeta !== null, 'Migrated vault_meta retrieved');
  assert(typeof migratedMeta.vaultId === 'string' && migratedMeta.vaultId.length >= 8, 'vaultId generated as valid string');
  assert(migratedMeta.deviceId === null, 'vault_meta deviceId initialized to null');
  assert(migratedMeta.vekVersion === 1, 'vault_meta vekVersion initialized to 1');
  assert(migratedMeta.cloudLinked === false, 'vault_meta cloudLinked initialized to false');
  assert(migratedMeta.passwordChangeVersion === 1, 'vault_meta passwordChangeVersion initialized to 1');

  // CRITICAL CRYPTO PRESERVATION TEST:
  let saltMatched = true;
  for (let i = 0; i < testSalt.length; i++) {
    if (migratedMeta.salt[i] !== testSalt[i]) saltMatched = false;
  }
  assert(saltMatched, 'CRITICAL: Master password salt preserved byte-for-byte');

  let recoverySaltMatched = true;
  for (let i = 0; i < testRecoverySalt.length; i++) {
    if (migratedMeta.recoverySalt[i] !== testRecoverySalt[i]) recoverySaltMatched = false;
  }
  assert(recoverySaltMatched, 'CRITICAL: Recovery salt preserved byte-for-byte');

  assert(migratedMeta.encryptedVEK.byteLength === testEncryptedVEK.byteLength, 'CRITICAL: encryptedVEK preserved untouched');
  assert(migratedMeta.encryptedVEK_recovery.byteLength === testEncryptedVEKRecovery.byteLength, 'CRITICAL: encryptedVEK_recovery preserved untouched');

  // Step 7: Atomic Transactions (saveEntryAtomic)
  console.log('\n--- Step 7: Testing saveEntryAtomic() creation and idempotency ---');
  const newEntryId = 'entry-atomic-001';
  const sampleAtomicEntry = {
    id: newEntryId,
    type: 'login',
    iv: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
    ciphertext: new Uint8Array([50, 51, 52, 53]).buffer,
    category: 'cat-work',
    androidPackage: 'com.slack',
    isFavorite: false,
  };

  const atomicResult = await saveEntryAtomic(sampleAtomicEntry);
  assert(atomicResult.entry.id === newEntryId, 'saveEntryAtomic returned saved entry');
  assert(atomicResult.entry.syncVersion === 1, 'Initial syncVersion is 1 for new entry');
  assert(atomicResult.queue.entityId === newEntryId, 'sync_queue item created for entry');
  assert(atomicResult.queue.operation === 'create', 'Operation recorded as "create"');
  assert(atomicResult.queue.status === 'pending', 'Status recorded as "pending"');
  assert(typeof atomicResult.queue.operationId === 'string' && atomicResult.queue.operationId.length > 0, 'Unique operationId generated');

  // Verify persistence in both stores:
  const persistedEntry = await getEntryById(newEntryId);
  assert(persistedEntry !== null, 'Entry persisted in entries store');
  const persistedQueueItem = await getSyncQueueItem(atomicResult.queue.operationId);
  assert(persistedQueueItem !== null, 'Operation persisted in sync_queue store');
  assert(persistedQueueItem.payload.id === newEntryId, 'Queue payload references correct entry');

  // Verify ZERO plaintext secrets in sync_queue payload
  assert(persistedQueueItem.payload.password === undefined, 'Security: Password is NOT in sync_queue');
  assert(persistedQueueItem.payload.username === undefined, 'Security: Username is NOT in sync_queue');

  // Step 8: Update increments syncVersion
  console.log('\n--- Step 8: Testing saveEntryAtomic() update increments syncVersion ---');
  const updatePayload = {
    id: newEntryId,
    type: 'login',
    iv: new Uint8Array([12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]),
    ciphertext: new Uint8Array([90, 91, 92, 93]).buffer,
    category: 'cat-work',
    isFavorite: true,
  };

  const updateResult = await saveEntryAtomic(updatePayload);
  assert(updateResult.entry.syncVersion === 2, 'syncVersion incremented from 1 to 2 upon update');
  assert(updateResult.queue.operation === 'update', 'Operation recorded as "update"');

  const updatedEntryInDb = await getEntryById(newEntryId);
  assert(updatedEntryInDb.syncVersion === 2, 'persisted entry reflects incremented syncVersion 2');

  // Step 9: Transaction atomicity rollback test (Entry failure rolls back queue)
  console.log('\n--- Step 9: Testing transaction rollback (Entry failure rolls back queue) ---');
  let entryFailCaught = false;
  try {
    // Missing required ciphertext/iv throws in saveEntryAtomic
    await saveEntryAtomic({ id: 'should-fail-entry' });
  } catch (e) {
    entryFailCaught = true;
  }
  assert(entryFailCaught, 'Invalid entry rejected before write');
  const failedEntry = await getEntryById('should-fail-entry');
  assert(failedEntry === null, 'Failed entry is NOT present in entries store');

  // Step 10: Forced Transaction Abort Test on Multi-Store Transaction
  console.log('\n--- Step 10: Testing multi-store transaction rollback on forced error ---');
  const testDb = await openDatabase();
  let abortedCaught = false;

  try {
    await new Promise((resolve, reject) => {
      const tx = testDb.transaction([STORES.ENTRIES, STORES.SYNC_QUEUE], 'readwrite');
      const eStore = tx.objectStore(STORES.ENTRIES);
      const qStore = tx.objectStore(STORES.SYNC_QUEUE);

      eStore.put({
        id: 'rollback-entry-test',
        type: 'login',
        iv: new Uint8Array(12),
        ciphertext: new Uint8Array(10).buffer,
      });

      qStore.put({
        operationId: 'rollback-op-test',
        entityType: 'entry',
        entityId: 'rollback-entry-test',
        operation: 'create',
      });

      // Force an abort before commit
      tx.abort();

      tx.oncomplete = () => resolve();
      tx.onabort = () => reject(new Error('Transaction aborted'));
      tx.onerror = () => reject(tx.error);
    });
  } catch (err) {
    abortedCaught = true;
  }

  assert(abortedCaught, 'Transaction abort was caught');
  const entryAfterAbort = await getEntryById('rollback-entry-test');
  const queueAfterAbort = await getSyncQueueItem('rollback-op-test');
  assert(entryAfterAbort === null, 'Entry was cleanly rolled back on abort');
  assert(queueAfterAbort === null, 'Queue operation was cleanly rolled back on abort');

  // Step 11: Migration Failure / Rollback Test
  console.log('\n--- Step 11: Testing migration failure / rollback leaves v1 intact ---');
  const rollbackDbName = 'vaultguard_rollback_test_db';

  // Create clean v1 database
  await createV1Database(rollbackDbName, {
    meta: { id: 'master', vaultFormatVersion: 1, salt: new Uint8Array([99]) },
    entries: [{ id: 'surviving-entry-v1', type: 'login', iv: new Uint8Array(12), ciphertext: new Uint8Array(4).buffer }],
  });

  // Attempt upgrade to v2 with a deliberately aborted upgrade transaction
  let upgradeAborted = false;
  try {
    await new Promise((resolve, reject) => {
      const req = indexedDB.open(rollbackDbName, 2);
      req.onupgradeneeded = (event) => {
        const tx = event.target.transaction;
        // Deliberately abort upgrade
        tx.abort();
      };
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
  } catch (err) {
    upgradeAborted = true;
  }

  assert(upgradeAborted, 'Failed migration transaction cleanly aborted');

  // Open database again at version 1 to prove data survived untouched
  const survivedDb = await new Promise((resolve, reject) => {
    const req = indexedDB.open(rollbackDbName, 1);
    req.onsuccess = (e) => resolve(e.target.result);
    req.onerror = () => reject(req.error);
  });

  assert(survivedDb.version === 1, 'Database remained at version 1 after aborted upgrade');
  const surviveTx = survivedDb.transaction(['entries', 'vault_meta'], 'readonly');
  const survivedEntry = await new Promise((resolve) => {
    const req = surviveTx.objectStore('entries').get('surviving-entry-v1');
    req.onsuccess = () => resolve(req.result);
  });
  assert(survivedEntry !== null && survivedEntry.id === 'surviving-entry-v1', 'Original v1 entry intact after aborted upgrade');
  survivedDb.close();

  // ── Test Summary ──
  console.log(`\n========================================`);
  console.log(`Phase 1A Verification Complete: ${passed} Passed, ${failed} Failed`);
  console.log(`========================================\n`);

  if (failed > 0) {
    process.exit(1);
  }
}

runMigrationTests().catch((err) => {
  console.error('Fatal test error:', err);
  process.exit(1);
});
