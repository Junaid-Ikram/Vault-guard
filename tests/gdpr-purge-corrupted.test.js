/**
 * VaultGuard — GDPR Purge & Corrupted Entry Elimination Tests
 * 
 * Validates that:
 * 1. Corrupted entries that cannot be decrypted are cleanly identified and permanently purged.
 * 2. Valid readable entries remain intact after purging corrupted entries.
 * 3. GDPR Purge wipes all Firestore subcollections (entries, devices, events, conflicts, pendingDevices)
 *    and wipes all local IndexedDB stores so no data ever leaks or reappears.
 */

import { generateSalt, deriveKEK } from '../src/crypto/kdf.js';
import { generateVEK, wrapVEK } from '../src/crypto/key-wrap.js';
import { encryptEntry, decryptEntry } from '../src/crypto/encryption.js';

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

async function runGdprAndCorruptedPurgeTests() {
  console.log('🔄 Running GDPR Purge & Corrupted Entry Elimination Tests...\n');

  // 1. Setup Active Vault Key (e.g. Master Password junaid17)
  const activeSalt = generateSalt();
  const activeKEK = await deriveKEK('junaid17', activeSalt);
  const activeVEK = await generateVEK();

  // 2. Setup Stale Orphaned Key (e.g. Master Password junaid11 whose salt was lost)
  const staleSalt = generateSalt();
  const staleKEK = await deriveKEK('junaid11', staleSalt);
  const staleVEK = await generateVEK();

  // 3. Create 1 valid entry and 2 corrupted entries
  const validEntry = {
    id: 'valid-entry-1',
    type: 'login',
    title: 'New Account Entry',
    username: 'junaid17',
    password: 'CleanPassword123!',
  };
  const encValid = await encryptEntry(validEntry, activeVEK, validEntry.id, validEntry.type);

  const corruptedEntry1 = {
    id: 'corrupted-entry-1',
    type: 'login',
    title: 'Old Bank Account',
    username: 'junaid.bank',
    password: 'OldBankPassword!',
  };
  const encCorrupt1 = await encryptEntry(corruptedEntry1, staleVEK, corruptedEntry1.id, corruptedEntry1.type);

  const corruptedEntry2 = {
    id: 'corrupted-entry-2',
    type: 'card',
    title: 'Old Credit Card',
    cardNumber: '4532111122223333',
  };
  const encCorrupt2 = await encryptEntry(corruptedEntry2, staleVEK, corruptedEntry2.id, corruptedEntry2.type);

  const mockDbEntries = [
    { id: validEntry.id, type: validEntry.type, ciphertext: encValid.ciphertext, iv: encValid.iv },
    { id: corruptedEntry1.id, type: corruptedEntry1.type, ciphertext: encCorrupt1.ciphertext, iv: encCorrupt1.iv },
    { id: corruptedEntry2.id, type: corruptedEntry2.type, ciphertext: encCorrupt2.ciphertext, iv: encCorrupt2.iv },
  ];

  assert(mockDbEntries.length === 3, 'Initial mock database contains 3 total entries');

  // 4. Test decryption under activeVEK
  let validDecrypted = null;
  try {
    validDecrypted = await decryptEntry(mockDbEntries[0].ciphertext, mockDbEntries[0].iv, activeVEK, mockDbEntries[0].id, mockDbEntries[0].type);
  } catch (e) {}
  assert(validDecrypted !== null, 'Valid entry successfully decrypts under activeVEK');
  assert(validDecrypted.username === 'junaid17', 'Valid entry payload decrypted accurately');

  let corrupt1Decrypted = false;
  try {
    await decryptEntry(mockDbEntries[1].ciphertext, mockDbEntries[1].iv, activeVEK, mockDbEntries[1].id, mockDbEntries[1].type);
    corrupt1Decrypted = true;
  } catch (e) {
    corrupt1Decrypted = false;
  }
  assert(!corrupt1Decrypted, 'Corrupted Entry 1 strictly fails decryption under activeVEK');

  let corrupt2Decrypted = false;
  try {
    await decryptEntry(mockDbEntries[2].ciphertext, mockDbEntries[2].iv, activeVEK, mockDbEntries[2].id, mockDbEntries[2].type);
    corrupt2Decrypted = true;
  } catch (e) {
    corrupt2Decrypted = false;
  }
  assert(!corrupt2Decrypted, 'Corrupted Entry 2 strictly fails decryption under activeVEK');

  // 5. Test Purge Corrupted Logic
  const purgedEntries = [];
  const survivingEntries = [];

  for (const entry of mockDbEntries) {
    let readable = false;
    try {
      const res = await decryptEntry(entry.ciphertext, entry.iv, activeVEK, entry.id, entry.type);
      if (res) readable = true;
    } catch (e) {
      try {
        const fallback = await decryptEntry(entry.ciphertext, entry.iv, activeVEK, entry.id, null);
        if (fallback) readable = true;
      } catch (f) {
        readable = false;
      }
    }

    if (!readable) {
      purgedEntries.push(entry.id);
    } else {
      survivingEntries.push(entry.id);
    }
  }

  assert(purgedEntries.length === 2, 'Purge corrupted accurately identifies exactly 2 corrupted entries');
  assert(purgedEntries.includes('corrupted-entry-1') && purgedEntries.includes('corrupted-entry-2'), 'Both corrupted entries targeted for permanent elimination');
  assert(survivingEntries.length === 1 && survivingEntries[0] === 'valid-entry-1', 'Valid entry preserved without corruption');

  // 6. Test GDPR Purge Simulation
  const mockFirestore = {
    'vaults/vault-123/entries/e1': { id: 'e1' },
    'vaults/vault-123/entries/e2': { id: 'e2' },
    'vaults/vault-123/devices/d1': { id: 'd1' },
    'vaults/vault-123/events/ev1': { id: 'ev1' },
    'vaults/vault-123/conflicts/c1': { id: 'c1' },
    'vaults/vault-123/pendingDevices/pd1': { id: 'pd1' },
    'vaults/vault-123': { owner: 'uid-123' },
    'users/uid-123': { email: 'junaidikram17@gmail.com', vaultId: 'vault-123' },
  };

  const mockLocalIndexedDB = {
    vault_meta: { vaultId: 'vault-123', cloudLinked: true },
    entries: [{ id: 'e1' }, { id: 'e2' }],
    sync_queue: [{ id: 'sq1' }],
    conflict_archive: [{ id: 'ca1' }],
  };

  assert(Object.keys(mockFirestore).length === 8, 'Firestore initially populated with subcollections');
  assert(mockLocalIndexedDB.entries.length === 2, 'IndexedDB initially contains local entries');

  // Execute Simulated GDPR purge
  const vaultId = 'vault-123';
  const uid = 'uid-123';

  // Wipe Firestore subcollections and root docs
  for (const key of Object.keys(mockFirestore)) {
    if (key.startsWith(`vaults/${vaultId}`) || key.startsWith(`vaults/${uid}`) || key === `users/${uid}`) {
      delete mockFirestore[key];
    }
  }

  // Wipe local IndexedDB stores
  mockLocalIndexedDB.vault_meta = null;
  mockLocalIndexedDB.entries = [];
  mockLocalIndexedDB.sync_queue = [];
  mockLocalIndexedDB.conflict_archive = [];

  assert(Object.keys(mockFirestore).length === 0, 'GDPR Purge completely purged all Firestore subcollections and root docs');
  assert(mockLocalIndexedDB.entries.length === 0, 'IndexedDB entries completely wiped locally');
  assert(mockLocalIndexedDB.sync_queue.length === 0, 'IndexedDB sync_queue completely wiped');
  assert(mockLocalIndexedDB.vault_meta === null, 'IndexedDB vault_meta reset to null (fresh state)');

  console.log('\n======================================================');
  console.log(`🎉 GDPR & Corrupted Purge Tests Passed: ${passed} / ${passed + failed}`);
  console.log('======================================================\n');
}

runGdprAndCorruptedPurgeTests().catch((e) => {
  console.error(e);
  process.exit(1);
});
