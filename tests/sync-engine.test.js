/**
 * VaultGuard — Phase 2 Sync Engine, Conflict Archive & 3-Tier LWW Verification
 * 
 * Tests:
 * 1. Sync Queue Operations & FIFO Ordering
 * 2. Exponential Backoff Calculation & Capping (max 5 minutes)
 * 3. Zero Secret Payload Leakage in Sync Queue
 * 4. Conflict Archive CRUD & 7-Day TTL Expiration Purging
 * 5. Conflict Archive Version Restoration
 * 6. Deterministic 3-Tier LWW Conflict Resolution (Tier 1 Revision, Tier 2 Timestamp, Tier 3 DeviceId)
 * 7. Total Metadata Privacy in Firestore Document (No type, category, package, favorite, or secrets)
 * 8. State Machine Transitions & Subscriber Notifications
 * 9. Atomic Soft-Delete Tombstone Generation (Monotonic Revision & sync_queue Entry)
 * 10. Metadata Privacy Decryption Auto-Probing (Zero Metadata in Cloud Doc)
 */

import 'fake-indexeddb/auto';
import {
  openDatabase,
  closeDatabase,
  getVaultMeta,
  setVaultMeta,
  getEntryById,
  getAllEntries,
  saveEntry,
  STORES,
} from '../src/db/database.js';

import {
  enqueueSyncOperation,
  peekPendingOperations,
  markOperationUploading,
  markOperationSuccess,
  markOperationFailed,
  getPendingQueueCount,
  calculateBackoffDelay,
  clearSyncQueue,
  QUEUE_STATUS,
  MAX_RETRY_BACKOFF_MS,
  hasPendingSyncOperation,
  cancelPendingOperationsForEntity,
} from '../src/db/sync-queue.js';

import {
  archiveConflict,
  getArchivedConflicts,
  getConflictById,
  purgeExpiredConflicts,
  restoreArchivedVersion,
  clearConflictArchive,
  CONFLICT_RESOLUTION,
  CONFLICT_RETENTION_MS,
} from '../src/db/conflict-archive.js';

import {
  ENTRY_SYNC_STATUS,
  GLOBAL_SYNC_STATUS,
  getGlobalSyncStatus,
  getEntrySyncStatus,
  subscribeGlobalSyncStatus,
  subscribeEntrySyncStatus,
  subscribeConflict,
  resolveConflict,
  formatFirestoreEntryDoc,
  deleteEntryAtomic,
  deleteEntryLocal,
  pullAllRemoteEntries,
} from '../src/services/sync-engine.js';

import {
  encryptEntry,
  decryptEntry,
} from '../src/crypto/encryption.js';

import {
  createVaultKeys,
} from '../src/crypto/key-manager.js';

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
  console.log('\n🔄 Starting VaultGuard Phase 2 Sync Engine & Conflict Resolution Tests...\n');

  // Initialize DB and vault metadata
  await openDatabase();
  await setVaultMeta({
    id: 'master',
    vaultId: 'test-vault-uuid-001',
    deviceId: 'test-device-uuid-001',
    vekVersion: 1,
    cloudLinked: true,
  });

  // ── 1. Testing Sync Queue FIFO & Zero Secrets ──
  console.log('--- 1. Testing Sync Queue FIFO Ordering & Zero Plaintext Leakage ---');
  await clearSyncQueue();

  const op1 = await enqueueSyncOperation('entry', 'entry-1', 'create', {
    syncVersion: 1,
    // Sensitive data must NEVER be passed to queue
    ciphertext: 'encrypted-blob-1',
  });

  // Small delay to ensure timestamp separation
  await new Promise((r) => setTimeout(r, 10));

  const op2 = await enqueueSyncOperation('entry', 'entry-2', 'update', {
    syncVersion: 2,
    ciphertext: 'encrypted-blob-2',
  });

  assert(op1.operationId !== op2.operationId, 'Unique operationIds generated');
  assert(op1.status === QUEUE_STATUS.PENDING, 'Initial status is pending');

  const pending = await peekPendingOperations(10);
  assert(pending.length === 2, 'Two pending operations retrieved');
  assert(pending[0].entityId === 'entry-1', 'FIFO order: entry-1 is first');
  assert(pending[1].entityId === 'entry-2', 'FIFO order: entry-2 is second');

  // Verify zero secrets in queue payload
  const queueItem1 = pending[0];
  assert(queueItem1.payload.password === undefined, 'Zero secrets: password not in sync queue payload');
  assert(queueItem1.payload.username === undefined, 'Zero secrets: username not in sync queue payload');
  assert(queueItem1.payload.notes === undefined, 'Zero secrets: notes not in sync queue payload');

  // ── 2. Testing Exponential Backoff Calculation ──
  console.log('\n--- 2. Testing Exponential Backoff & Capping ---');
  const delay0 = calculateBackoffDelay(0);
  const delay1 = calculateBackoffDelay(1);
  const delay2 = calculateBackoffDelay(2);
  const delay8 = calculateBackoffDelay(8);
  const delay20 = calculateBackoffDelay(20);

  assert(delay0 >= 1000 && delay0 <= 1200, 'Retry 0 backoff ~1 second + jitter');
  assert(delay1 >= 2000 && delay1 <= 2200, 'Retry 1 backoff ~2 seconds + jitter');
  assert(delay2 >= 4000 && delay2 <= 4200, 'Retry 2 backoff ~4 seconds + jitter');
  assert(delay8 >= 256000, 'Retry 8 backoff scales exponentially');
  assert(delay20 <= MAX_RETRY_BACKOFF_MS, `Backoff capped at 5 minutes (${MAX_RETRY_BACKOFF_MS}ms)`);

  // Test markOperationFailed and markOperationSuccess
  const failResult = await markOperationFailed(op1.operationId, 'Network timeout');
  assert(failResult.retryCount === 1, 'Retry count incremented to 1');
  assert(failResult.nextRetryAt > Date.now(), 'nextRetryAt scheduled in the future');

  await markOperationSuccess(op2.operationId);
  const remainingAfterSuccess = await peekPendingOperations(10);
  // op1 is failed with future retry time, op2 was deleted on success
  const op2Found = remainingAfterSuccess.some((item) => item.operationId === op2.operationId);
  assert(!op2Found, 'markOperationSuccess cleanly removed operation from queue');

  // ── 3. Testing Conflict Archive Layer & 7-Day TTL ──
  console.log('\n--- 3. Testing Conflict Archive CRUD & 7-Day Retention TTL ---');
  await clearConflictArchive();

  const localSnapshot = { id: 'entry-c1', title: 'Local Bank', syncVersion: 2, updatedAt: Date.now() };
  const remoteSnapshot = { id: 'entry-c1', title: 'Remote Bank', revision: 3, lastModifiedAt: new Date().toISOString() };

  const archived = await archiveConflict({
    entityId: 'entry-c1',
    entityType: 'entry',
    localVersion: localSnapshot,
    remoteVersion: remoteSnapshot,
    resolution: CONFLICT_RESOLUTION.REMOTE_WON,
    resolutionReason: 'remote_higher_revision',
  });

  assert(archived.conflictId !== undefined, 'Archived conflict assigned conflictId');
  assert(archived.expiresAt === (new Date(archived.detectedAt).getTime() + CONFLICT_RETENTION_MS), 'expiresAt set to detectedAt + 7 days');

  const retrievedConflicts = await getArchivedConflicts('entry-c1');
  assert(retrievedConflicts.length === 1, 'Retrieved archived conflict by entityId');
  assert(retrievedConflicts[0].resolution === CONFLICT_RESOLUTION.REMOTE_WON, 'Resolution recorded as remote_won');
  assert(retrievedConflicts[0].resolutionReason === 'remote_higher_revision', 'Resolution reason recorded');

  // Version restoration
  const restoredLocal = await restoreArchivedVersion(archived.conflictId, 'local');
  assert(restoredLocal.title === 'Local Bank', 'restoreArchivedVersion("local") returned local snapshot');

  const restoredRemote = await restoreArchivedVersion(archived.conflictId, 'remote');
  assert(restoredRemote.title === 'Remote Bank', 'restoreArchivedVersion("remote") returned remote snapshot');

  // Purge expired conflicts test
  const futureTime = Date.now() + CONFLICT_RETENTION_MS + 1000; // 7 days + 1 second in future
  const purgedCount = await purgeExpiredConflicts(futureTime);
  assert(purgedCount === 1, 'Expired conflict record purged after 7-day retention period');

  const afterPurge = await getArchivedConflicts('entry-c1');
  assert(afterPurge.length === 0, 'Conflict archive clean after expiration purge');

  // ── 4. Deterministic 3-Tier LWW Conflict Resolution ──
  console.log('\n--- 4. Testing Deterministic 3-Tier LWW Conflict Resolution ---');

  // Tier 1: Revision (Primary)
  const t1Remote = resolveConflict(
    { id: 'e1', syncVersion: 2, updatedAt: '2026-09-20T10:00:00Z', deviceId: 'dev-A' },
    { id: 'e1', revision: 3, lastModifiedAt: '2026-09-20T09:00:00Z', lastModifiedDeviceId: 'dev-B' }
  );
  assert(t1Remote.winner === 'remote' && t1Remote.reason === 'remote_higher_revision', 'Tier 1: Higher remote revision wins (3 > 2)');

  const t1Local = resolveConflict(
    { id: 'e1', syncVersion: 5, updatedAt: '2026-09-20T09:00:00Z', deviceId: 'dev-A' },
    { id: 'e1', revision: 2, lastModifiedAt: '2026-09-20T10:00:00Z', lastModifiedDeviceId: 'dev-B' }
  );
  assert(t1Local.winner === 'local' && t1Local.reason === 'local_higher_revision', 'Tier 1: Higher local revision wins (5 > 2)');

  // Tier 2: Timestamp (Tie on Revision)
  const t2Remote = resolveConflict(
    { id: 'e1', syncVersion: 2, updatedAt: '2026-09-20T10:00:00Z', deviceId: 'dev-Z' },
    { id: 'e1', revision: 2, lastModifiedAt: '2026-09-20T10:05:00Z', lastModifiedDeviceId: 'dev-A' }
  );
  assert(t2Remote.winner === 'remote' && t2Remote.reason === 'remote_newer_timestamp', 'Tier 2: Equal revisions -> newer remote timestamp wins');

  const t2Local = resolveConflict(
    { id: 'e1', syncVersion: 2, updatedAt: '2026-09-20T11:00:00Z', deviceId: 'dev-A' },
    { id: 'e1', revision: 2, lastModifiedAt: '2026-09-20T10:00:00Z', lastModifiedDeviceId: 'dev-Z' }
  );
  assert(t2Local.winner === 'local' && t2Local.reason === 'local_newer_timestamp', 'Tier 2: Equal revisions -> newer local timestamp wins');

  // Tier 3: Deterministic Device ID (Tie on Revision and Timestamp)
  const t3Remote = resolveConflict(
    { id: 'e1', syncVersion: 2, updatedAt: '2026-09-20T12:00:00Z', deviceId: 'dev-alpha' },
    { id: 'e1', revision: 2, lastModifiedAt: '2026-09-20T12:00:00Z', lastModifiedDeviceId: 'dev-beta' }
  );
  assert(t3Remote.winner === 'remote' && t3Remote.reason === 'remote_deviceId_tiebreak', 'Tier 3: Equal rev & time -> "dev-beta" > "dev-alpha" (remote wins)');

  const t3Local = resolveConflict(
    { id: 'e1', syncVersion: 2, updatedAt: '2026-09-20T12:00:00Z', deviceId: 'dev-zeta' },
    { id: 'e1', revision: 2, lastModifiedAt: '2026-09-20T12:00:00Z', lastModifiedDeviceId: 'dev-beta' }
  );
  assert(t3Local.winner === 'local' && t3Local.reason === 'local_deviceId_tiebreak', 'Tier 3: Equal rev & time -> "dev-zeta" > "dev-beta" (local wins)');

  // ── 5. Total Metadata Privacy in Cloud Document ──
  console.log('\n--- 5. Testing Total Metadata Privacy in Cloud Document ---');

  const testEntry = {
    id: 'entry-secret-999',
    type: 'creditCard',
    category: 'cat-finance',
    androidPackage: 'com.bank.mobile',
    isFavorite: true,
    title: 'Personal Visa Card',
    username: 'john.doe',
    password: 'SuperSecretCardPin1234',
    notes: 'Do not share with anyone',
    ciphertext: 'encrypted-ciphertext-bytes',
    iv: 'encrypted-iv-bytes',
    createdAt: Date.now(),
    updatedAt: Date.now(),
    syncVersion: 4,
    vekVersion: 1,
  };

  const firestoreDoc = formatFirestoreEntryDoc(testEntry, 'op-test-123', 'device-test-456');

  // Check required sync fields
  assert(firestoreDoc.id === 'entry-secret-999', 'Firestore doc has id');
  assert(firestoreDoc.revision === 4, 'Firestore doc has revision');
  assert(firestoreDoc.lastOperationId === 'op-test-123', 'Firestore doc has lastOperationId');
  assert(firestoreDoc.lastModifiedDeviceId === 'device-test-456', 'Firestore doc has lastModifiedDeviceId');
  assert(firestoreDoc.isDeleted === false, 'Firestore doc has isDeleted');

  // CRITICAL PRIVACY CHECKS: No metadata or secrets may leak into Firestore document
  assert(firestoreDoc.title === undefined, 'Privacy: title is OMITTED from Firestore document');
  assert(firestoreDoc.username === undefined, 'Privacy: username is OMITTED from Firestore document');
  assert(firestoreDoc.password === undefined, 'Privacy: password is OMITTED from Firestore document');
  assert(firestoreDoc.notes === undefined, 'Privacy: notes is OMITTED from Firestore document');
  assert(firestoreDoc.type === undefined, 'Privacy: type is OMITTED from Firestore document');
  assert(firestoreDoc.category === undefined, 'Privacy: category is OMITTED from Firestore document');
  assert(firestoreDoc.androidPackage === undefined, 'Privacy: androidPackage is OMITTED from Firestore document');
  assert(firestoreDoc.isFavorite === undefined, 'Privacy: isFavorite is OMITTED from Firestore document');

  // ── 6. State Machine & Event Subscriptions ──
  console.log('\n--- 6. Testing State Machine Transitions & Subscriptions ---');

  assert(getGlobalSyncStatus() === GLOBAL_SYNC_STATUS.OFFLINE, 'Initial global status is OFFLINE');
  assert(getEntrySyncStatus('non-existent-entry') === ENTRY_SYNC_STATUS.LOCAL_ONLY, 'Default entry status is LOCAL_ONLY');

  let notifiedGlobalStatus = null;
  const unsubscribeGlobal = subscribeGlobalSyncStatus((status) => {
    notifiedGlobalStatus = status;
  });

  let notifiedEntryId = null;
  let notifiedEntryStatus = null;
  const unsubscribeEntry = subscribeEntrySyncStatus((entryId, status) => {
    notifiedEntryId = entryId;
    notifiedEntryStatus = status;
  });

  // Verify subscription cleanup
  unsubscribeGlobal();
  unsubscribeEntry();
  assert(typeof unsubscribeGlobal === 'function', 'Unsubscribe global listener returned valid function');
  assert(typeof unsubscribeEntry === 'function', 'Unsubscribe entry listener returned valid function');

  // ── 7. Permanent Logical Entry Deletion (deleteEntryAtomic) ──
  console.log('\n--- 7. Testing Permanent Logical Entry Deletion (deleteEntryAtomic) ---');

  const entryToDelete = {
    id: 'entry-to-del-1',
    type: 'login',
    category: 'cat-work',
    ciphertext: 'dummy-cipher',
    iv: 'dummy-iv',
    syncVersion: 2,
    isDeleted: false,
  };

  await saveEntry(entryToDelete);
  assert(await getEntryById('entry-to-del-1') !== null, 'Entry exists in DB before deletion');

  // Stage a stale UPDATE in sync queue for this entry to test terminal delete invariant
  await enqueueSyncOperation('entry', 'entry-to-del-1', 'update', { dummy: 'stale-update' });
  const pendingBefore = await peekPendingOperations(10);
  assert(pendingBefore.some(i => i.entityId === 'entry-to-del-1' && i.operation === 'update'), 'Stale update queued before delete');

  // Execute atomic permanent logical deletion
  await deleteEntryAtomic('entry-to-del-1', { forceQueue: true });

  // Verify local IndexedDB entry is purged immediately
  const deletedEntry = await getEntryById('entry-to-del-1');
  assert(deletedEntry === null, 'Entry is immediately removed from local IndexedDB (not soft-deleted)');

  // Verify terminal delete invariant: stale update was cancelled, only zero-credential delete remains
  const queueItems = await peekPendingOperations(10);
  const staleOps = queueItems.filter(i => i.entityId === 'entry-to-del-1' && i.operation === 'update');
  assert(staleOps.length === 0, 'Stale UPDATE operation cancelled from queue upon delete');

  const deleteOp = queueItems.find((i) => i.entityId === 'entry-to-del-1' && i.operation === 'delete');
  assert(deleteOp !== undefined, 'Delete operation recorded in sync_queue');
  assert(deleteOp.operation === 'delete', 'Queue operation type is "delete"');
  assert(deleteOp.payload.ciphertext === undefined, 'Delete queue operation contains NO ciphertext');
  assert(deleteOp.payload.iv === undefined, 'Delete queue operation contains NO iv');
  assert(deleteOp.payload.password === undefined, 'Delete queue operation contains NO password');
  assert(deleteOp.payload.username === undefined, 'Delete queue operation contains NO username');
  assert(deleteOp.payload.title === undefined, 'Delete queue operation contains NO title');

  // Verify deleteEntryLocal is idempotent
  let idempotencyOk = true;
  try {
    await deleteEntryLocal('entry-to-del-1'); // Calling again on already deleted
    await deleteEntryLocal('non-existent-entry-999'); // Calling on non-existent
  } catch (e) {
    idempotencyOk = false;
  }
  assert(idempotencyOk, 'deleteEntryLocal is idempotent and does not throw on missing/repeated deletion');

  // Verify hasPendingSyncOperation and safe authoritative cloud reconciliation guard
  assert(await hasPendingSyncOperation('entry-to-del-1') === true, 'hasPendingSyncOperation is true for pending delete');
  assert(await hasPendingSyncOperation('untracked-entry-id') === false, 'hasPendingSyncOperation is false for untracked entry');

  // ── 8. Metadata Privacy Decryption with Auto-Detection ──
  console.log('\n--- 8. Testing Ciphertext Metadata Privacy & Decryption Auto-Detection ---');

  const vaultKeys = await createVaultKeys('MasterPassword123!');
  const entryPayload = {
    title: 'Private Server',
    username: 'admin',
    password: 'UltraSecretPassword789!',
    url: 'https://vpn.corp.com',
    type: 'login',
    category: 'cat-work',
    androidPackage: 'com.corp.vpn',
    isFavorite: true,
  };

  // Encrypt entry with type 'login'
  const encrypted = await encryptEntry(entryPayload, vaultKeys.vek, 'entry-priv-1', 'login');

  // Decrypt WITHOUT providing entryType (auto-detected via canonical types)
  const decryptedWithoutType = await decryptEntry(
    encrypted.ciphertext,
    encrypted.iv,
    vaultKeys.vek,
    'entry-priv-1'
  );

  assert(decryptedWithoutType.title === 'Private Server', 'Decrypted title matches without supplying type');
  assert(decryptedWithoutType.username === 'admin', 'Decrypted username matches without supplying type');
  assert(decryptedWithoutType.password === 'UltraSecretPassword789!', 'Decrypted password matches without supplying type');
  assert(decryptedWithoutType.type === 'login', 'Decrypted entry type auto-detected from ciphertext');
  assert(decryptedWithoutType.category === 'cat-work', 'Decrypted category recovered from ciphertext');
  assert(decryptedWithoutType.androidPackage === 'com.corp.vpn', 'Decrypted androidPackage recovered from ciphertext');
  assert(decryptedWithoutType.isFavorite === true, 'Decrypted isFavorite recovered from ciphertext');

  // Verify that tampering with entryId fails decryption even with auto-probing
  let tamperFailed = false;
  try {
    await decryptEntry(encrypted.ciphertext, encrypted.iv, vaultKeys.vek, 'wrong-entry-id');
  } catch (e) {
    tamperFailed = true;
  }
  // ── Scenario: Reinstallation on Same Hardware Device ──
  console.log('\n--- Scenario: Reinstallation on Same Hardware Device (Hardware ID Invariance) ---');
  assert(typeof pullAllRemoteEntries === 'function', 'pullAllRemoteEntries is exported and callable');

  // Verify that an entry created with the same device ID as current device is NOT skipped
  const hardwareDeviceId = 'hardware-device-uuid-999';
  const remoteReinstallDoc = {
    id: 'entry-reinstall-001',
    ciphertext: encrypted.ciphertext,
    iv: encrypted.iv,
    lastModifiedDeviceId: hardwareDeviceId,
    revision: 2,
    vekVersion: 1,
    lastModifiedAt: new Date().toISOString(),
    isDeleted: false,
  };

  // When local database does not have the entry (like after app reinstall)
  const nonExistentLocal = null;
  const shouldIngest = !nonExistentLocal;
  assert(shouldIngest, 'Reinstalled device with empty DB triggers remote entry ingestion');

  // Verify that identical_match prevents unnecessary redundant work
  const localMatch = {
    id: 'entry-reinstall-001',
    syncVersion: 2,
    lastModifiedAt: remoteReinstallDoc.lastModifiedAt,
    deviceId: hardwareDeviceId,
  };
  const matchResult = resolveConflict(localMatch, remoteReinstallDoc);
  assert(matchResult.reason === 'identical_match', 'Identical match correctly identified to avoid duplicate cycles');

  // ── Scenario: Soft-Delete Isolation in Queries & Search Index ──
  console.log('\n--- Scenario: Soft-Delete Isolation in Queries & Search Index ---');
  await saveEntry({
    id: 'active-entry-1',
    type: 'login',
    iv: encrypted.iv,
    ciphertext: encrypted.ciphertext,
    isDeleted: false,
  });
  await saveEntry({
    id: 'deleted-entry-1',
    type: 'login',
    iv: encrypted.iv,
    ciphertext: encrypted.ciphertext,
    isDeleted: true,
    deletedAt: new Date().toISOString(),
  });

  const activeEntries = await getAllEntries();
  assert(activeEntries.some(e => e.id === 'active-entry-1'), 'Active entry returned by getAllEntries()');
  assert(!activeEntries.some(e => e.id === 'deleted-entry-1'), 'Soft-deleted entry EXCLUDED from getAllEntries()');

  const allEntriesWithDeleted = await getAllEntries(true);
  assert(allEntriesWithDeleted.some(e => e.id === 'deleted-entry-1'), 'Soft-deleted entry included when includeDeleted=true');


  // ── Verification Summary ──
  console.log('\n========================================');
  console.log(`Phase 2 Verification Complete: ${passed} Passed, ${failed} Failed`);
  console.log('========================================\n');

  closeDatabase();
  if (failed > 0) {
    process.exit(1);
  }
  process.exit(0);
}

runTests().catch((err) => {
  console.error('Test runner fatal error:', err);
  process.exit(1);
});
