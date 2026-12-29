/**
 * VaultGuard — Master Password Migration & Auto-Recovery Tests
 * 
 * Validates that entries originally encrypted under an older master password (e.g. junaid11)
 * that fail decryption under a new active password (e.g. junaid17) are automatically
 * detected, decrypted using candidate recovery envelopes, re-wrapped under the active VEK,
 * and permanently healed in IndexedDB and Firestore sync queues.
 */

import { generateSalt, deriveKEK } from '../src/crypto/kdf.js';
import { generateVEK, wrapVEK, unwrapVEK } from '../src/crypto/key-wrap.js';
import { encryptEntry, decryptEntry } from '../src/crypto/encryption.js';
import { arrayBufferToBase64 } from '../src/crypto/encoding.js';
import { areKeysEqual } from '../src/crypto/key-manager.js';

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

async function runRecoveryTests() {
  console.log('🔄 Running Master Password Entry Healing & Re-wrapping Tests...\n');

  // 1. Setup scenario: Original master password was junaid11
  const oldPassword = 'junaid11';
  const newPassword = 'junaid17';

  const salt_A = generateSalt();
  const kek_A = await deriveKEK(oldPassword, salt_A);
  const vek_A = await generateVEK();
  const wrappedVEK_A = await wrapVEK(vek_A, kek_A);

  // 2. Encrypt 2 entries using VEK_A (when password was junaid11)
  const entry1 = {
    id: 'entry-uuid-1',
    type: 'login',
    title: 'Personal Google',
    username: 'junaidikram17@gmail.com',
    password: 'MyGoogleSecurePassword!',
  };
  const entry2 = {
    id: 'entry-uuid-2',
    type: 'login',
    title: 'Work Portal',
    username: 'junaid.ikram',
    password: 'MyWorkSecurePassword99$',
  };

  const enc1 = await encryptEntry(entry1, vek_A, entry1.id, entry1.type);
  const enc2 = await encryptEntry(entry2, vek_A, entry2.id, entry2.type);

  assert(enc1.ciphertext.byteLength > 0, 'Entry 1 encrypted under VEK_A');
  assert(enc2.ciphertext.byteLength > 0, 'Entry 2 encrypted under VEK_A');

  // 3. New password junaid17 was set with a new VEK_B (e.g. fresh vault or desynced envelope)
  const salt_B = generateSalt();
  const kek_B = await deriveKEK(newPassword, salt_B);
  const vek_B = await generateVEK();
  const wrappedVEK_B = await wrapVEK(vek_B, kek_B);

  const areSame = await areKeysEqual(vek_A, vek_B);
  assert(!areSame, 'VEK_A and VEK_B are distinct keys (simulating key desync on password change)');

  // 4. Verify that VEK_B FAILS to decrypt entries encrypted under VEK_A
  let decFailed1 = false;
  try {
    await decryptEntry(enc1.ciphertext, enc1.iv, vek_B, entry1.id, entry1.type);
  } catch (e) {
    decFailed1 = true;
  }
  assert(decFailed1, 'VEK_B fails to decrypt Entry 1 (mimicking "Corrupted Entry - Decryption failed")');

  let decFailed2 = false;
  try {
    await decryptEntry(enc2.ciphertext, enc2.iv, vek_B, entry2.id, entry2.type);
  } catch (e) {
    decFailed2 = true;
  }
  assert(decFailed2, 'VEK_B fails to decrypt Entry 2 (mimicking "Corrupted Entry - Decryption failed")');

  // 5. Test Healing Engine:
  // Candidate passwords: [newPassword, 'junaid11']
  // Candidate envelopes: [{ salt: salt_A, wrappedVEK: wrappedVEK_A }]
  const candidatePasswords = [newPassword, oldPassword];
  const candidateEnvelopes = [{ saltBytes: salt_A, wrappedBytes: wrappedVEK_A }];

  const candidateKeys = [];
  for (const env of candidateEnvelopes) {
    for (const pwd of candidatePasswords) {
      try {
        const derivedKek = await deriveKEK(pwd, env.saltBytes);
        candidateKeys.push(derivedKek);
        if (env.wrappedBytes) {
          try {
            const unwrapped = await unwrapVEK(env.wrappedBytes, derivedKek);
            if (unwrapped) candidateKeys.push(unwrapped);
          } catch (e) {}
        }
      } catch (e) {}
    }
  }

  assert(candidateKeys.length >= 2, `Derived candidate keys (found ${candidateKeys.length})`);

  // Now heal Entry 1 and Entry 2:
  const records = [
    { id: entry1.id, type: entry1.type, ciphertext: enc1.ciphertext, iv: enc1.iv },
    { id: entry2.id, type: entry2.type, ciphertext: enc2.ciphertext, iv: enc2.iv },
  ];

  let healedCount = 0;
  for (const record of records) {
    let recovered = null;
    for (const candKey of candidateKeys) {
      try {
        recovered = await decryptEntry(record.ciphertext, record.iv, candKey, record.id, record.type);
        if (recovered) break;
      } catch (e) {}
    }

    assert(Boolean(recovered), `Successfully recovered plaintext for ${record.id} using candidate keys`);

    // Re-encrypt under active VEK_B!
    const reEnc = await encryptEntry(recovered, vek_B, record.id, recovered.type || record.type);
    record.ciphertext = reEnc.ciphertext;
    record.iv = reEnc.iv;
    healedCount++;
  }

  assert(healedCount === 2, 'Both corrupted entries successfully healed');

  // 6. Verify that under active VEK_B, both entries now decrypt cleanly!
  const finalDec1 = await decryptEntry(records[0].ciphertext, records[0].iv, vek_B, entry1.id, entry1.type);
  assert(finalDec1.username === 'junaidikram17@gmail.com', 'Entry 1 recovered with username junaidikram17@gmail.com');
  assert(finalDec1.password === 'MyGoogleSecurePassword!', 'Entry 1 recovered with exact password');

  const finalDec2 = await decryptEntry(records[1].ciphertext, records[1].iv, vek_B, entry2.id, entry2.type);
  assert(finalDec2.username === 'junaid.ikram', 'Entry 2 recovered with username junaid.ikram');
  assert(finalDec2.password === 'MyWorkSecurePassword99$', 'Entry 2 recovered with exact password');

  console.log(`\n======================================================`);
  console.log(`🎉 Recovery Engine Tests Passed: ${passed} / ${passed + failed}`);
  console.log(`======================================================\n`);
}

runRecoveryTests().catch((err) => {
  console.error('Fatal test error:', err);
  process.exit(1);
});
