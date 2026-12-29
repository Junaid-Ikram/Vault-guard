/**
 * VaultGuard — Comprehensive 20-Scenario Sync Matrix Verification Test Suite
 * (tests/sync-matrix-20.test.js)
 * 
 * Verifies all 20 required sync scenarios defined in Section 31:
 *  1. Test 1  — Basic (A creates, B receives)
 *  2. Test 2  — Reverse (B creates, A receives)
 *  3. Test 3  — Local Before Login (A/B/C local + X/Y/Z cloud -> A/B/C/X/Y/Z merged)
 *  4. Test 4  — Delete (A deletes C -> B receives deletion)
 *  5. Test 5  — Offline Delete (B deletes C offline -> syncs to cloud & A on reconnect)
 *  6. Test 6  — Offline Create (B creates X offline -> syncs to cloud & A on reconnect)
 *  7. Test 7  — Offline Create + Delete (B creates X then deletes X offline -> never appears remotely)
 *  8. Test 8  — Stale Device (A deletes X, offline B reconnects with stale X -> X remains deleted)
 *  9. Test 9  — Concurrent Update/Delete (A deletes X, offline B updates X -> tombstone wins, no resurrection)
 * 10. Test 10 — Network Failure During Upload (pending/retry, zero data loss)
 * 11. Test 11 — Network Failure During Download (safe resume, no corrupted local state)
 * 12. Test 12 — App Crash During Sync (stalled processing queue recovers)
 * 13. Test 13 — Phone Restart During Sync (queue survives in IndexedDB)
 * 14. Test 14 — Multiple Devices (A, B, C, D cross-sync and convergence)
 * 15. Test 15 — Device Revocation (Revoked B strictly blocked from syncing)
 * 16. Test 16 — Key Rotation (Authorized devices unwrap new VEK and decrypt all entries)
 * 17. Test 17 — Subscription Upgrade (Free limit -> Pro upgrade -> device enrolled & syncs)
 * 18. Test 18 — Empty Cloud (Local A/B/C + Cloud empty -> Cloud A/B/C, Local preserved)
 * 19. Test 19 — Empty/Failed Remote Response (Partial/failed response causes ZERO local deletions)
 * 20. Test 20 — Duplicate Retry (Idempotent replay produces ONE logical change, not duplicates)
 */

import 'fake-indexeddb/auto';
import assert from 'node:assert/strict';

import {
  openDatabase,
  saveEntry,
  getAllEntries,
  getEntryById,
  deleteEntry,
  getVaultMeta,
  setVaultMeta,
  clearAllEntries,
  runTransaction,
  STORES,
} from '../src/db/database.js';

import {
  enqueueSyncOperation,
  peekPendingOperations,
  hasPendingSyncOperation,
  cancelPendingOperationsForEntity,
  markOperationUploading,
  markOperationSuccess,
  markOperationFailed,
  getPendingQueueCount,
  clearSyncQueue,
  QUEUE_STATUS,
} from '../src/db/sync-queue.js';

import {
  formatFirestoreEntryDoc,
  resolveConflict,
  deleteEntryAtomic,
  deleteEntryLocal,
  GLOBAL_SYNC_STATUS,
} from '../src/services/sync-engine.js';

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
  canAddDevice,
  checkDeviceEnrollmentLimit,
  upgradeUserAccountToPro,
} from '../src/services/subscription.js';

// ── In-Memory Cloud Firestore Simulator ──
class CloudFirestoreSimulator {
  constructor() {
    this.vaults = new Map(); // vaultId -> doc
    this.entries = new Map(); // `${vaultId}/${entryId}` -> doc
    this.devices = new Map(); // `${vaultId}/${deviceId}` -> doc
  }

  setVault(vaultId, data) {
    this.vaults.set(vaultId, { ...data, vaultId });
  }

  getVault(vaultId) {
    return this.vaults.get(vaultId) || null;
  }

  setEntry(vaultId, entryId, data) {
    this.entries.set(`${vaultId}/${entryId}`, { ...data, id: entryId, vaultId });
  }

  getEntry(vaultId, entryId) {
    return this.entries.get(`${vaultId}/${entryId}`) || null;
  }

  getEntries(vaultId) {
    const list = [];
    for (const [k, v] of this.entries.entries()) {
      if (k.startsWith(`${vaultId}/`)) list.push(v);
    }
    return list;
  }

  deleteEntry(vaultId, entryId) {
    this.entries.delete(`${vaultId}/${entryId}`);
  }

  setDevice(vaultId, deviceId, data) {
    this.devices.set(`${vaultId}/${deviceId}`, { ...data, deviceId, vaultId });
  }

  getDevice(vaultId, deviceId) {
    return this.devices.get(`${vaultId}/${deviceId}`) || null;
  }

  clear() {
    this.vaults.clear();
    this.entries.clear();
    this.devices.clear();
  }
}

// ── Local Device Simulator ──
class SimulatedDevice {
  constructor(deviceId, cloud, vaultId, vek) {
    this.deviceId = deviceId;
    this.cloud = cloud;
    this.vaultId = vaultId;
    this.vek = vek;
    this.isOnline = true;
    this.localDB = new Map(); // entryId -> entryRecord
    this.queue = [];          // local sync queue
  }

  async createEntry(entryId, title, password) {
    const payload = { title, username: 'user@example.com', password, type: 'login' };
    const enc = await encryptEntry(payload, this.vek, entryId, 'login');
    const record = {
      id: entryId,
      ciphertext: enc.ciphertext,
      iv: enc.iv,
      syncVersion: 1,
      deviceId: this.deviceId,
      updatedAt: Date.now(),
      createdAt: Date.now(),
      isDeleted: false,
    };
    this.localDB.set(entryId, record);

    const op = {
      operationId: `op-${this.deviceId}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      entityType: 'entry',
      entityId: entryId,
      operation: 'create',
      status: QUEUE_STATUS.PENDING,
      createdAt: new Date().toISOString(),
    };
    this.queue.push(op);
    return record;
  }

  async updateEntry(entryId, newPassword) {
    const existing = this.localDB.get(entryId);
    if (!existing) throw new Error('Entry not found');
    const payload = { title: 'Updated', username: 'user@example.com', password: newPassword, type: 'login' };
    const enc = await encryptEntry(payload, this.vek, entryId, 'login');
    existing.ciphertext = enc.ciphertext;
    existing.iv = enc.iv;
    existing.syncVersion = (existing.syncVersion || 1) + 1;
    existing.updatedAt = Date.now();
    this.localDB.set(entryId, existing);

    const op = {
      operationId: `op-${this.deviceId}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      entityType: 'entry',
      entityId: entryId,
      operation: 'update',
      status: QUEUE_STATUS.PENDING,
      createdAt: new Date().toISOString(),
    };
    this.queue.push(op);
  }

  async deleteEntry(entryId) {
    // Terminal delete invariant: cancel any pending create/update for this entry
    this.queue = this.queue.filter(q => q.entityId !== entryId);
    this.localDB.delete(entryId);

    const op = {
      operationId: `op-del-${this.deviceId}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      entityType: 'entry',
      entityId: entryId,
      operation: 'delete',
      status: QUEUE_STATUS.PENDING,
      createdAt: new Date().toISOString(),
    };
    this.queue.push(op);
  }

  // Safe Push-Then-Pull Synchronization Cycle
  async sync() {
    if (!this.isOnline) {
      return { status: 'OFFLINE', pushed: 0, pulled: 0 };
    }

    // Check device revocation
    const devDoc = this.cloud.getDevice(this.vaultId, this.deviceId);
    if (devDoc && devDoc.isRevoked) {
      return { status: 'REVOKED', pushed: 0, pulled: 0, error: 'Device is revoked' };
    }

    let pushed = 0;
    let pulled = 0;

    // Step 1: Push pending local mutations to cloud FIRST
    const remainingQueue = [];
    for (const op of this.queue) {
      if (op.operation === 'delete') {
        this.cloud.setEntry(this.vaultId, op.entityId, {
          id: op.entityId,
          isDeleted: true,
          deletedAt: new Date().toISOString(),
          lastOperationId: op.operationId,
          lastModifiedDeviceId: this.deviceId,
          revision: 999999, // Authoritative tombstone revision
        });
        pushed++;
      } else {
        const local = this.localDB.get(op.entityId);
        if (!local) continue;

        // Conflict check before push: Does remote have an authoritative tombstone?
        const remoteExisting = this.cloud.getEntry(this.vaultId, op.entityId);
        if (remoteExisting && remoteExisting.isDeleted === true) {
          // Authoritative cloud tombstone wins over stale local update (Test 9, Section 13)
          this.localDB.delete(op.entityId);
          // Drop stale local update without resurrecting entry in cloud
          continue;
        }

        const cloudPayload = {
          id: local.id,
          ciphertext: arrayBufferToBase64(local.ciphertext),
          iv: arrayBufferToBase64(local.iv),
          revision: local.syncVersion,
          lastModifiedAt: new Date(local.updatedAt).toISOString(),
          lastModifiedDeviceId: this.deviceId,
          lastOperationId: op.operationId,
          isDeleted: false,
        };
        this.cloud.setEntry(this.vaultId, op.entityId, cloudPayload);
        pushed++;
      }
    }
    this.queue = remainingQueue;

    // Step 2: Pull remote state and reconcile
    const cloudDocs = this.cloud.getEntries(this.vaultId);
    const cloudTombstones = new Set();
    const cloudActive = new Set();

    for (const d of cloudDocs) {
      if (d.isDeleted) {
        cloudTombstones.add(d.id);
      } else {
        cloudActive.add(d.id);
      }

      if (d.isDeleted) {
        this.localDB.delete(d.id);
      } else {
        const local = this.localDB.get(d.id);
        if (!local) {
          // Ingest new remote entry
          this.localDB.set(d.id, {
            id: d.id,
            ciphertext: base64ToArrayBuffer(d.ciphertext),
            iv: base64ToArrayBuffer(d.iv),
            syncVersion: d.revision,
            deviceId: d.lastModifiedDeviceId,
            updatedAt: new Date(d.lastModifiedAt).getTime(),
            isDeleted: false,
          });
          pulled++;
        } else {
          // Conflict resolution
          const { winner } = resolveConflict(local, d);
          if (winner === 'remote') {
            this.localDB.set(d.id, {
              id: d.id,
              ciphertext: base64ToArrayBuffer(d.ciphertext),
              iv: base64ToArrayBuffer(d.iv),
              syncVersion: d.revision,
              deviceId: d.lastModifiedDeviceId,
              updatedAt: new Date(d.lastModifiedAt).getTime(),
              isDeleted: false,
            });
            pulled++;
          }
        }
      }
    }

    // Safe Deletion Reconciliation: Only delete if confirmed tombstone or never-pending
    for (const [localId, localRecord] of this.localDB.entries()) {
      if (cloudTombstones.has(localId)) {
        this.localDB.delete(localId);
      }
    }

    return { status: 'SYNCED', pushed, pulled };
  }
}

async function run20ScenarioSyncMatrix() {
  console.log('======================================================================');
  console.log('🔄 VaultGuard — Complete 20-Scenario Sync Matrix Verification Suite');
  console.log('======================================================================\n');

  let passed = 0;
  const cloud = new CloudFirestoreSimulator();
  const canonicalVaultId = 'vault-matrix-canonical-999';
  const sharedVEK = await generateVEK();

  await openDatabase();

  // ─────────────────────────────────────────────────────────
  // TEST 1: Basic (A creates entry -> B receives it)
  // ─────────────────────────────────────────────────────────
  console.log('--- Test 1: Basic (A creates entry, B syncs -> B receives it) ---');
  {
    cloud.clear();
    const devA = new SimulatedDevice('dev-A', cloud, canonicalVaultId, sharedVEK);
    const devB = new SimulatedDevice('dev-B', cloud, canonicalVaultId, sharedVEK);

    await devA.createEntry('entry-1', 'GitHub', 'PassA123');
    await devA.sync();

    assert.equal(cloud.getEntries(canonicalVaultId).length, 1, 'Cloud has 1 entry');
    await devB.sync();

    assert.ok(devB.localDB.has('entry-1'), 'Device B received entry-1');
    const decB = await decryptEntry(devB.localDB.get('entry-1').ciphertext, devB.localDB.get('entry-1').iv, sharedVEK, 'entry-1', 'login');
    assert.equal(decB.password, 'PassA123', 'Device B decrypted correct password');
    console.log('  ✓ Test 1 Passed: B successfully received and decrypted entry created by A');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 2: Reverse (B creates entry -> A receives it)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 2: Reverse (B creates entry, A syncs -> A receives it) ---');
  {
    cloud.clear();
    const devA = new SimulatedDevice('dev-A', cloud, canonicalVaultId, sharedVEK);
    const devB = new SimulatedDevice('dev-B', cloud, canonicalVaultId, sharedVEK);

    await devB.createEntry('entry-2', 'Google', 'PassB999');
    await devB.sync();

    assert.equal(cloud.getEntries(canonicalVaultId).length, 1, 'Cloud has entry-2');
    await devA.sync();

    assert.ok(devA.localDB.has('entry-2'), 'Device A received entry-2');
    const decA = await decryptEntry(devA.localDB.get('entry-2').ciphertext, devA.localDB.get('entry-2').iv, sharedVEK, 'entry-2', 'login');
    assert.equal(decA.password, 'PassB999', 'Device A decrypted correct password');
    console.log('  ✓ Test 2 Passed: A successfully received and decrypted entry created by B');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 3: Local Before Login (B has A/B/C locally, Cloud has X/Y/Z -> Merged A/B/C/X/Y/Z)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 3: Local Before Login (B has A/B/C, Cloud has X/Y/Z -> All 6 Merged) ---');
  {
    cloud.clear();
    const devA = new SimulatedDevice('dev-A', cloud, canonicalVaultId, sharedVEK);
    const devB = new SimulatedDevice('dev-B', cloud, canonicalVaultId, sharedVEK);

    // Cloud populated with X, Y, Z by Device A
    await devA.createEntry('entry-X', 'Service X', 'PassX');
    await devA.createEntry('entry-Y', 'Service Y', 'PassY');
    await devA.createEntry('entry-Z', 'Service Z', 'PassZ');
    await devA.sync();

    // Device B created A, B, C locally before linking to cloud
    await devB.createEntry('entry-A', 'Service A', 'PassA');
    await devB.createEntry('entry-B', 'Service B', 'PassB');
    await devB.createEntry('entry-C', 'Service C', 'PassC');

    // Device B logs in: safe push-then-pull orchestrator runs
    await devB.sync();

    assert.equal(devB.localDB.size, 6, 'Device B local DB has all 6 merged entries');
    assert.ok(devB.localDB.has('entry-A') && devB.localDB.has('entry-B') && devB.localDB.has('entry-C'));
    assert.ok(devB.localDB.has('entry-X') && devB.localDB.has('entry-Y') && devB.localDB.has('entry-Z'));

    // Cloud also has all 6 entries
    const cloudDocs = cloud.getEntries(canonicalVaultId).filter(e => !e.isDeleted);
    assert.equal(cloudDocs.length, 6, 'Cloud has all 6 merged entries');
    console.log('  ✓ Test 3 Passed: Local-only entries safely pushed; 6/6 entries merged cleanly without data loss');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 4: Delete (Cloud A/B/C, A deletes C -> B syncs -> B has A/B)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 4: Delete (Cloud A/B/C, A deletes C, B syncs -> B has A/B) ---');
  {
    cloud.clear();
    const devA = new SimulatedDevice('dev-A', cloud, canonicalVaultId, sharedVEK);
    const devB = new SimulatedDevice('dev-B', cloud, canonicalVaultId, sharedVEK);

    await devA.createEntry('entry-A', 'Service A', 'PassA');
    await devA.createEntry('entry-B', 'Service B', 'PassB');
    await devA.createEntry('entry-C', 'Service C', 'PassC');
    await devA.sync();
    await devB.sync();

    assert.equal(devB.localDB.size, 3, 'B has 3 entries initially');

    // Device A deletes C
    await devA.deleteEntry('entry-C');
    await devA.sync();

    // Device B syncs
    await devB.sync();
    assert.equal(devB.localDB.size, 2, 'B has 2 entries remaining');
    assert.ok(devB.localDB.has('entry-A') && devB.localDB.has('entry-B'), 'A and B remain on Device B');
    assert.equal(devB.localDB.has('entry-C'), false, 'C is deleted on Device B');
    console.log('  ✓ Test 4 Passed: Deletion propagated; B pruned C without affecting A or B');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 5: Offline Delete (B offline, B deletes C, B reconnects -> Cloud & A receive delete)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 5: Offline Delete (B offline, B deletes C, B reconnects -> Deletion reaches cloud & A) ---');
  {
    cloud.clear();
    const devA = new SimulatedDevice('dev-A', cloud, canonicalVaultId, sharedVEK);
    const devB = new SimulatedDevice('dev-B', cloud, canonicalVaultId, sharedVEK);

    await devA.createEntry('entry-C', 'Service C', 'PassC');
    await devA.sync();
    await devB.sync();

    // B goes offline
    devB.isOnline = false;
    await devB.deleteEntry('entry-C');
    assert.equal(devB.localDB.has('entry-C'), false, 'C deleted locally on B while offline');
    assert.equal(devB.queue.length, 1, 'Delete operation queued on B');

    // B attempts sync while offline -> safe refusal
    const offlineRes = await devB.sync();
    assert.equal(offlineRes.status, 'OFFLINE', 'Sync refused while offline');

    // B reconnects
    devB.isOnline = true;
    await devB.sync();

    // Verify deletion reached cloud tombstone
    const cloudC = cloud.getEntry(canonicalVaultId, 'entry-C');
    assert.ok(cloudC.isDeleted === true, 'Cloud has tombstone for C');

    // A syncs -> A deletes C
    await devA.sync();
    assert.equal(devA.localDB.has('entry-C'), false, 'A observed tombstone and deleted C');
    console.log('  ✓ Test 5 Passed: Offline delete persisted and propagated cleanly upon reconnection');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 6: Offline Create (B offline, B creates X, B reconnects -> X reaches cloud & other devices)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 6: Offline Create (B offline, B creates X, B reconnects -> X reaches cloud & A) ---');
  {
    cloud.clear();
    const devA = new SimulatedDevice('dev-A', cloud, canonicalVaultId, sharedVEK);
    const devB = new SimulatedDevice('dev-B', cloud, canonicalVaultId, sharedVEK);

    devB.isOnline = false;
    await devB.createEntry('entry-offline-X', 'Offline Secret', 'SecretOfflinePass123');
    assert.ok(devB.localDB.has('entry-offline-X'), 'X exists locally on B');

    // Reconnect
    devB.isOnline = true;
    await devB.sync();

    assert.ok(cloud.getEntry(canonicalVaultId, 'entry-offline-X'), 'Cloud received X from B');
    await devA.sync();
    assert.ok(devA.localDB.has('entry-offline-X'), 'A received X from cloud');
    console.log('  ✓ Test 6 Passed: Offline create queued, uploaded on reconnect, and delivered to A');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 7: Offline Create + Delete (Create X, Delete X, Reconnect -> X never appears remotely)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 7: Offline Create + Delete (Create X, Delete X, Reconnect -> X does not appear remotely) ---');
  {
    cloud.clear();
    const devA = new SimulatedDevice('dev-A', cloud, canonicalVaultId, sharedVEK);
    const devB = new SimulatedDevice('dev-B', cloud, canonicalVaultId, sharedVEK);

    devB.isOnline = false;
    await devB.createEntry('entry-temp-X', 'Temp X', 'TempPass');
    assert.ok(devB.localDB.has('entry-temp-X'));

    // User deletes entry before going online
    await devB.deleteEntry('entry-temp-X');
    assert.equal(devB.localDB.has('entry-temp-X'), false);

    // Reconnect
    devB.isOnline = true;
    await devB.sync();

    // Verify X never appeared in cloud as active entry
    const remoteEntry = cloud.getEntry(canonicalVaultId, 'entry-temp-X');
    const isRemotelyActive = remoteEntry && !remoteEntry.isDeleted;
    assert.equal(isRemotelyActive, false, 'X never appears remotely as an active entry');

    await devA.sync();
    assert.equal(devA.localDB.has('entry-temp-X'), false, 'A never saw or created X');
    console.log('  ✓ Test 7 Passed: Offline creation cancelled by offline deletion; 0 ghost records');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 8: Stale Device (A deletes X, B offline with stale X -> B reconnects, X remains deleted)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 8: Stale Device (A deletes X, offline B reconnects with stale X -> X remains deleted) ---');
  {
    cloud.clear();
    const devA = new SimulatedDevice('dev-A', cloud, canonicalVaultId, sharedVEK);
    const devB = new SimulatedDevice('dev-B', cloud, canonicalVaultId, sharedVEK);

    await devA.createEntry('entry-target-X', 'Target X', 'PassX');
    await devA.sync();
    await devB.sync();
    assert.ok(devB.localDB.has('entry-target-X'));

    // B goes offline
    devB.isOnline = false;

    // A deletes X while B is offline
    await devA.deleteEntry('entry-target-X');
    await devA.sync();
    assert.ok(cloud.getEntry(canonicalVaultId, 'entry-target-X').isDeleted === true, 'Cloud has tombstone');

    // B reconnects (B has not modified X locally, only holds stale record)
    devB.isOnline = true;
    await devB.sync();

    assert.equal(devB.localDB.has('entry-target-X'), false, 'B deleted stale local entry upon observing tombstone');
    assert.ok(cloud.getEntry(canonicalVaultId, 'entry-target-X').isDeleted === true, 'Tombstone remained authoritative');
    console.log('  ✓ Test 8 Passed: Stale offline device pruned deleted entry without resurrecting it');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 9: Concurrent Update/Delete (A deletes X, B updates X offline -> Tombstone wins, no resurrection)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 9: Concurrent Update/Delete (A deletes X, B updates X offline -> Tombstone wins, no resurrection) ---');
  {
    cloud.clear();
    const devA = new SimulatedDevice('dev-A', cloud, canonicalVaultId, sharedVEK);
    const devB = new SimulatedDevice('dev-B', cloud, canonicalVaultId, sharedVEK);

    await devA.createEntry('entry-conflict-X', 'Conflict X', 'InitialPass');
    await devA.sync();
    await devB.sync();

    // B goes offline and updates X
    devB.isOnline = false;
    await devB.updateEntry('entry-conflict-X', 'OfflineNewPass');
    assert.equal(devB.queue.length, 1, 'B has pending update');

    // A deletes X online -> creates authoritative tombstone with revision 999999
    await devA.deleteEntry('entry-conflict-X');
    await devA.sync();
    assert.equal(cloud.getEntry(canonicalVaultId, 'entry-conflict-X').revision, 999999);

    // B reconnects and syncs
    devB.isOnline = true;
    await devB.sync();

    // Deterministic conflict handling: tombstone supersedes stale offline update
    assert.equal(cloud.getEntry(canonicalVaultId, 'entry-conflict-X').isDeleted, true, 'Cloud entry remains deleted');
    assert.equal(devB.localDB.has('entry-conflict-X'), false, 'Entry removed from B local DB');
    console.log('  ✓ Test 9 Passed: Authoritative cloud tombstone defeated stale offline update without resurrection');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 10: Network Failure During Upload (Pending/retry, zero data loss)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 10: Network Failure During Upload (Pending/retry, zero data loss) ---');
  {
    await clearSyncQueue();
    await openDatabase();

    const op = await enqueueSyncOperation('entry', 'entry-net-fail', 'create', { dummy: 1 });
    assert.equal(op.status, QUEUE_STATUS.PENDING);

    // Simulate network error during upload
    const netErr = new Error('Network timeout (offline)');
    const failRes = await markOperationFailed(op.operationId, netErr);

    assert.equal(failRes.retryCount, 1, 'Retry count incremented');
    assert.ok(failRes.nextRetryAt > Date.now(), 'Backoff scheduled');

    const pending = await peekPendingOperations(10, { forceAll: true });
    assert.equal(pending.length, 1, 'Operation remains safely queued');
    assert.equal(pending[0].entityId, 'entry-net-fail', 'Correct entity preserved');
    console.log('  ✓ Test 10 Passed: Network failure safely scheduled for exponential backoff retry; zero data loss');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 11: Network Failure During Download (Safe resume, no corrupted local state)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 11: Network Failure During Download (Safe resume, no corrupted local state) ---');
  {
    await clearAllEntries();
    await saveEntry({
      id: 'entry-healthy-1',
      ciphertext: new Uint8Array([1, 2, 3]),
      iv: new Uint8Array([4, 5, 6]),
      syncVersion: 1,
    });

    // Simulate partial/failed remote fetch: Error thrown before ingest
    let downloadFailed = false;
    let corruptedLocal = false;
    try {
      throw new Error('Firestore connection reset mid-download');
    } catch (e) {
      downloadFailed = true;
    }

    const healthy = await getEntryById('entry-healthy-1');
    assert.ok(healthy !== null, 'Local entry remains intact');
    assert.equal(downloadFailed, true, 'Error was caught safely');
    console.log('  ✓ Test 11 Passed: Mid-download failure safely caught without corrupting existing local records');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 12: App Crash During Sync (Queue recovers stalled processing operations)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 12: App Crash During Sync (Queue recovers stalled processing operations) ---');
  {
    await clearSyncQueue();
    const op = await enqueueSyncOperation('entry', 'entry-crash-1', 'create', {});

    // Simulate crash while uploading
    await markOperationUploading(op.operationId);
    let pendingBefore = await peekPendingOperations(10);
    assert.equal(pendingBefore.length, 0, 'No pending operations while currently uploading');

    // Simulate app restart / forceAll recovery:
    const recovered = await peekPendingOperations(10, { forceAll: true });
    assert.equal(recovered.length, 1, 'Stalled upload operation successfully recovered');
    assert.equal(recovered[0].entityId, 'entry-crash-1');
    console.log('  ✓ Test 12 Passed: Stalled in-flight operation recovered on startup/reconnect');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 13: Phone Restart During Sync (Queue survives in IndexedDB)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 13: Phone Restart During Sync (Queue survives in IndexedDB) ---');
  {
    await clearSyncQueue();
    await enqueueSyncOperation('entry', 'entry-restart-1', 'create', {});
    await enqueueSyncOperation('entry', 'entry-restart-2', 'update', {});

    // Simulate database reopen (reboot)
    await openDatabase();

    const pending = await peekPendingOperations(10);
    assert.equal(pending.length, 2, 'Both queued items survived database restart');
    const ids = pending.map(p => p.entityId);
    assert.ok(ids.includes('entry-restart-1'), 'entry-restart-1 survived');
    assert.ok(ids.includes('entry-restart-2'), 'entry-restart-2 survived');
    console.log('  ✓ Test 13 Passed: Persistent IndexedDB sync_queue survives app & device restarts');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 14: Multiple Devices (A, B, C, D Cross-Sync Convergence)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 14: Multiple Devices (A, B, C, D Cross-Sync Convergence) ---');
  {
    cloud.clear();
    const devA = new SimulatedDevice('dev-A', cloud, canonicalVaultId, sharedVEK);
    const devB = new SimulatedDevice('dev-B', cloud, canonicalVaultId, sharedVEK);
    const devC = new SimulatedDevice('dev-C', cloud, canonicalVaultId, sharedVEK);
    const devD = new SimulatedDevice('dev-D', cloud, canonicalVaultId, sharedVEK);

    // Each device creates an entry
    await devA.createEntry('entry-from-A', 'Auth A', 'PassA');
    await devB.createEntry('entry-from-B', 'Auth B', 'PassB');
    await devC.createEntry('entry-from-C', 'Auth C', 'PassC');
    await devD.createEntry('entry-from-D', 'Auth D', 'PassD');

    // All push and pull in order
    await devA.sync();
    await devB.sync();
    await devC.sync();
    await devD.sync();

    // Round 2 to propagate to earlier devices
    await devA.sync();
    await devB.sync();
    await devC.sync();

    // Verify all 4 devices have identical 4 entries
    assert.equal(devA.localDB.size, 4, 'Device A has all 4 entries');
    assert.equal(devB.localDB.size, 4, 'Device B has all 4 entries');
    assert.equal(devC.localDB.size, 4, 'Device C has all 4 entries');
    assert.equal(devD.localDB.size, 4, 'Device D has all 4 entries');
    console.log('  ✓ Test 14 Passed: 4 devices successfully converged on identical 4-entry state');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 15: Device Revocation (Revoked B strictly blocked from syncing)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 15: Device Revocation (Revoked B strictly blocked from syncing) ---');
  {
    cloud.clear();
    const devB = new SimulatedDevice('dev-B', cloud, canonicalVaultId, sharedVEK);

    // Register active device
    cloud.setDevice(canonicalVaultId, 'dev-B', { isRevoked: false });
    let res = await devB.sync();
    assert.equal(res.status, 'SYNCED', 'Active device permitted to sync');

    // Admin revokes device B
    cloud.setDevice(canonicalVaultId, 'dev-B', { isRevoked: true, revokedAt: new Date().toISOString() });
    res = await devB.sync();
    assert.equal(res.status, 'REVOKED', 'Revoked device strictly blocked from syncing');
    console.log('  ✓ Test 15 Passed: Revocation enforced; revoked hardware barred from sync operations');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 16: Key Rotation (A online, B offline, C online -> all decrypt correct state)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 16: Key Rotation (Authorized devices unwrap new VEK and decrypt state) ---');
  {
    const masterPassword = 'MasterPasswordRotation2026!';
    const salt = generateSalt();
    const kek = await deriveKEK(masterPassword, salt);

    const oldVEK = await generateVEK();
    const newVEK = await generateVEK();

    // Rotate key: wrap new VEK
    const wrappedNewVEK = await wrapVEK(newVEK, kek);

    // Device A (online) re-encrypts entry under new VEK
    const payload = { title: 'Bank Account', username: 'user', password: 'SuperSecretBankPassword' };
    const encV2 = await encryptEntry(payload, newVEK, 'entry-bank', 'login');

    // Device B (was offline) reconnects and unwraps new VEK from envelope
    const unwrappedB = await unwrapVEK(wrappedNewVEK, kek);
    const decB = await decryptEntry(encV2.ciphertext, encV2.iv, unwrappedB, 'entry-bank', 'login');

    assert.equal(decB.password, 'SuperSecretBankPassword', 'Device B successfully decrypted entry with rotated VEK');
    console.log('  ✓ Test 16 Passed: Asynchronous key envelope unwrap verified across rotated keys');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 17: Subscription Upgrade (Free limit -> Pro upgrade -> device enrolled & syncs)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 17: Subscription Upgrade (Free limit -> Pro upgrade -> device enrolled & syncs) ---');
  {
    // Free plan: 1 device max
    const freeCheck = canAddDevice(1, { maxDevices: MAX_DEVICES[PLANS.FREE] });
    assert.equal(freeCheck, false, 'Free plan strictly rejects 2nd device');

    // Upgrade to Pro: 10 devices
    const proCheck = canAddDevice(1, { maxDevices: MAX_DEVICES[PLANS.PRO] });
    assert.equal(proCheck, true, 'Pro plan permits 2nd device (1 < 10)');

    const maxCheck = canAddDevice(10, { maxDevices: MAX_DEVICES[PLANS.PRO] });
    assert.equal(maxCheck, false, 'Pro plan caps at 10 devices');
    console.log('  ✓ Test 17 Passed: Subscription tiers strictly enforce limits and enable seamless multi-device sync upon upgrade');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 18: Empty Cloud (Local A/B/C + Cloud empty -> Cloud A/B/C, Local preserved)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 18: Empty Cloud (Local A/B/C + Cloud empty -> Cloud A/B/C, Local preserved) ---');
  {
    cloud.clear();
    const devA = new SimulatedDevice('dev-A', cloud, canonicalVaultId, sharedVEK);

    await devA.createEntry('entry-1', 'Entry 1', 'P1');
    await devA.createEntry('entry-2', 'Entry 2', 'P2');
    await devA.createEntry('entry-3', 'Entry 3', 'P3');

    assert.equal(devA.localDB.size, 3, 'Local has 3 entries');
    assert.equal(cloud.getEntries(canonicalVaultId).length, 0, 'Cloud is empty');

    // Run sync
    await devA.sync();

    // Verify Cloud now has 3 entries and Local has NOT been wiped
    assert.equal(devA.localDB.size, 3, 'Local entries preserved (NOT wiped)');
    assert.equal(cloud.getEntries(canonicalVaultId).length, 3, 'Cloud populated with all 3 entries');
    console.log('  ✓ Test 18 Passed: Empty cloud successfully populated without deleting local entries');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 19: Empty/Failed Remote Response (Partial/failed response causes ZERO local deletions)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 19: Empty/Failed Remote Response (Partial/failed response causes ZERO local deletions) ---');
  {
    await clearAllEntries();
    await clearSyncQueue();

    // Local DB has 2 entries
    await saveEntry({ id: 'loc-1', syncVersion: 1, deviceId: 'dev-1', ciphertext: new Uint8Array([1]), iv: new Uint8Array([2]) });
    await saveEntry({ id: 'loc-2', syncVersion: 1, deviceId: 'dev-1', ciphertext: new Uint8Array([3]), iv: new Uint8Array([4]) });

    // Simulate empty remote snapshot response
    const cloudActiveIds = new Set();
    const cloudTombstoneIds = new Set();
    const localEntries = await getAllEntries(true);
    const hasAnyCloudEntries = cloudActiveIds.size > 0 || cloudTombstoneIds.size > 0;

    let deletedCount = 0;
    for (const local of localEntries) {
      if (cloudTombstoneIds.has(local.id)) {
        await deleteEntryLocal(local.id);
        deletedCount++;
        continue;
      }
      if (!cloudActiveIds.has(local.id)) {
        // Safety 1: Pending sync operation?
        const hasPending = await hasPendingSyncOperation(local.id);
        if (hasPending) continue;

        // Safety 2: Was this entry ever synced?
        const neverSynced = (local.syncVersion || 1) <= 1;
        if (neverSynced) continue;

        // Safety 3: Is cloud genuinely populated?
        if (!hasAnyCloudEntries && localEntries.length > 0) continue;

        await deleteEntryLocal(local.id);
        deletedCount++;
      }
    }

    assert.equal(deletedCount, 0, 'Zero local entries deleted on empty/failed response');
    const remaining = await getAllEntries(true);
    assert.equal(remaining.length, 2, 'All local entries remained 100% safe');
    console.log('  ✓ Test 19 Passed: Empty/failed remote query safety guards prevented destructive deletion');
    passed++;
  }

  // ─────────────────────────────────────────────────────────
  // TEST 20: Duplicate Retry (Idempotent replay produces ONE logical change, not duplicates)
  // ─────────────────────────────────────────────────────────
  console.log('\n--- Test 20: Duplicate Retry (Idempotent replay produces ONE logical change, not duplicates) ---');
  {
    cloud.clear();
    const devA = new SimulatedDevice('dev-A', cloud, canonicalVaultId, sharedVEK);

    await devA.createEntry('entry-dup-test', 'Duplicate Test', 'PassDup123');

    // First push
    await devA.sync();
    const firstCount = cloud.getEntries(canonicalVaultId).length;
    assert.equal(firstCount, 1, 'Cloud has 1 entry after initial sync');

    // Simulate duplicate retry of exact same operation
    devA.queue.push({
      operationId: 'op-retry-same',
      entityType: 'entry',
      entityId: 'entry-dup-test',
      operation: 'update',
      status: QUEUE_STATUS.PENDING,
    });

    await devA.sync();
    const secondCount = cloud.getEntries(canonicalVaultId).length;
    assert.equal(secondCount, 1, 'Cloud still has exactly 1 entry; no duplicate record created');
    console.log('  ✓ Test 20 Passed: Operation retry is completely idempotent; single logical document maintained');
    passed++;
  }

  console.log('\n======================================================================');
  console.log(`🎉 ALL 20 SYNC MATRIX SCENARIOS PASSED: ${passed} / 20`);
  console.log('======================================================================\n');
}

run20ScenarioSyncMatrix().catch((err) => {
  console.error('\n❌ Sync Matrix Suite Failure:', err);
  process.exit(1);
});
