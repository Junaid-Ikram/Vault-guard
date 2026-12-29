/**
 * VaultGuard — Phase 3 Device Trust, Authenticated Pairing & Recovery Tests
 * 
 * Verifies:
 * 1. Ephemeral ECDH P-256 Keypair Generation & Export/Import
 * 2. Canonical Session Transcript Binding
 * 3. HKDF Key Derivation & Shared Secret Agreement
 * 4. Transcript Tampering / Key Confusion Defense
 * 5. Authenticated VEK Wrapping & Unwrapping with Canonical AAD
 * 6. AAD Tamper Resistance during VEK Transfer
 * 7. Device Pairing Request Digital Signing & Verification
 * 8. VEK Rotation on Device Revocation (Re-encrypts all entries from v1 to v2)
 * 9. Old Revoked VEK Invalidation after Rotation
 * 10. Zero-Knowledge Cloud Account Recovery Derivation & Unlock
 * 11. Recovery Failure on Incorrect Recovery Key
 */

import 'fake-indexeddb/auto';

import {
  generateEphemeralECDHKeyPair,
  exportECDHPublicKey,
  importECDHPublicKey,
  buildPairingTranscript,
  derivePairingKey,
  buildVekTransferAAD,
  wrapVEKForPairing,
  unwrapVEKFromPairing,
} from '../src/crypto/ecdh.js';

import {
  getDeviceId,
  getDeviceIdentityPublicKey,
  signDevicePayload,
  verifyDeviceSignature,
  getOrCreateDeviceIdentityKey,
} from '../src/crypto/device-identity.js';

import {
  createVaultKeys,
  unlockWithPassword,
  unlockWithRecoveryKey,
} from '../src/crypto/key-manager.js';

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
  openDatabase,
  closeDatabase,
  setVaultMeta,
  getVaultMeta,
  saveEntry,
  getEntryById,
  getAllEntries,
} from '../src/db/database.js';

import {
  parseRecoveryKey,
  arrayBufferToBase64,
  base64ToArrayBuffer,
} from '../src/crypto/encoding.js';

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
  console.log('\n🤝 Starting VaultGuard Phase 3 Device Trust, Pairing & Recovery Tests...\n');

  await openDatabase();

  // ── 1. Ephemeral ECDH P-256 Keypair Generation ──
  console.log('--- 1. Testing Ephemeral ECDH Keypair Generation & Export/Import ---');

  const keyPairA = await generateEphemeralECDHKeyPair();
  assert(keyPairA.publicKey.algorithm.name === 'ECDH', 'Generated ECDH public key');
  assert(keyPairA.publicKey.algorithm.namedCurve === 'P-256', 'ECDH curve is P-256');

  const pubKeyA_Base64 = await exportECDHPublicKey(keyPairA.publicKey);
  assert(typeof pubKeyA_Base64 === 'string' && pubKeyA_Base64.length > 50, 'Exported public key to Base64 SPKI');

  const importedPubKeyA = await importECDHPublicKey(pubKeyA_Base64);
  assert(importedPubKeyA.algorithm.name === 'ECDH', 'Imported public key has algorithm ECDH');
  assert(importedPubKeyA.algorithm.namedCurve === 'P-256', 'Imported public key curve matches P-256');

  // ── 2. Canonical Session Transcript Binding ──
  console.log('\n--- 2. Testing Canonical Transcript Binding ---');

  const vaultId = 'vault-uuid-001';
  const requestId = 'req-uuid-002';
  const deviceAId = 'dev-approver-001';
  const deviceBId = 'dev-requestor-002';

  const keyPairB = await generateEphemeralECDHKeyPair();
  const pubKeyB_Base64 = await exportECDHPublicKey(keyPairB.publicKey);

  const transcriptString = buildPairingTranscript({
    vaultId,
    requestId,
    deviceAId,
    deviceBId,
    publicKeyA_Base64: pubKeyA_Base64,
    publicKeyB_Base64: pubKeyB_Base64,
    protocolVersion: '1',
  });

  assert(transcriptString.startsWith('VaultGuard-Device-Pairing-v1|'), 'Transcript starts with protocol domain separation');
  assert(transcriptString.includes(vaultId), 'Transcript binds vaultId');
  assert(transcriptString.includes(requestId), 'Transcript binds requestId');
  assert(transcriptString.includes(deviceAId) && transcriptString.includes(deviceBId), 'Transcript binds device IDs');

  // ── 3. HKDF Shared Secret Agreement & Transcript Tampering Defense ──
  console.log('\n--- 3. Testing HKDF Key Derivation & Tamper Resistance ---');

  // Device A derives pairing key using privateKeyA + pubKeyB
  const pairingKeyA = await derivePairingKey({
    localPrivateKey: keyPairA.privateKey,
    remotePublicKey: keyPairB.publicKey,
    transcriptString,
  });

  // Device B derives pairing key using privateKeyB + pubKeyA
  const pairingKeyB = await derivePairingKey({
    localPrivateKey: keyPairB.privateKey,
    remotePublicKey: keyPairA.publicKey,
    transcriptString,
  });

  assert(pairingKeyA.algorithm.name === 'AES-GCM', 'Device A derived AES-GCM pairing key');
  assert(pairingKeyB.algorithm.name === 'AES-GCM', 'Device B derived AES-GCM pairing key');

  // Verify both devices derived the identical key by encrypting on A and decrypting on B
  const testPayload = new TextEncoder().encode('TestSharedSecretAgreement123');
  const testIv = new Uint8Array(12);
  crypto.getRandomValues(testIv);

  const cipherFromA = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: testIv },
    pairingKeyA,
    testPayload
  );

  const decryptedOnB = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: testIv },
    pairingKeyB,
    cipherFromA
  );

  assert(new TextDecoder().decode(decryptedOnB) === 'TestSharedSecretAgreement123', 'Key agreement: Payload encrypted by Device A successfully decrypted by Device B');

  // Anti-tampering: Key confusion / relay attack with mismatched transcript
  const tamperedTranscript = transcriptString.replace(vaultId, 'attacker-vault-id');
  const attackerPairingKey = await derivePairingKey({
    localPrivateKey: keyPairB.privateKey,
    remotePublicKey: keyPairA.publicKey,
    transcriptString: tamperedTranscript,
  });

  let tamperDecryptFailed = false;
  try {
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: testIv },
      attackerPairingKey,
      cipherFromA
    );
  } catch (e) {
    tamperDecryptFailed = true;
  }
  assert(tamperDecryptFailed, 'Tampered transcript causes HKDF key mismatch & GCM decryption failure');

  // ── 4. Authenticated VEK Wrapping & Canonical AAD ──
  console.log('\n--- 4. Testing Authenticated VEK Transfer with Canonical AAD ---');

  const rawVek = await generateVEK();

  // Test encrypting an entry with original rawVek
  const sensitiveEntry = { title: 'Secret Note', password: 'TopSecret123!' };
  const entryEnc = await encryptEntry(sensitiveEntry, rawVek, 'test-entry-p1', 'login');

  // Approver wraps VEK
  const wrappedVek = await wrapVEKForPairing({
    vek: rawVek,
    pairingKey: pairingKeyA,
    vaultId,
    requestId,
    vekVersion: 1,
  });

  assert(typeof wrappedVek.iv === 'string', 'Wrapped VEK includes Base64 IV');
  assert(typeof wrappedVek.wrappedPayload === 'string', 'Wrapped VEK includes Base64 ciphertext');

  // Requestor unwraps VEK
  const { vek: unwrappedVek } = await unwrapVEKFromPairing({
    wrappedPayload: wrappedVek.wrappedPayload,
    iv: wrappedVek.iv,
    pairingKey: pairingKeyB,
    vaultId,
    requestId,
    vekVersion: 1,
  });

  assert(unwrappedVek.algorithm.name === 'AES-GCM', 'Unwrapped VEK is AES-GCM key');

  // Verify unwrapped VEK can decrypt the entry created with original VEK
  const decryptedEntry = await decryptEntry(entryEnc.ciphertext, entryEnc.iv, unwrappedVek, 'test-entry-p1', 'login');
  assert(decryptedEntry.password === 'TopSecret123!', 'Unwrapped VEK successfully decrypted original vault entry');

  // AAD Tampering: Changing vaultId or vekVersion fails unwrap
  let aadTamperFailed = false;
  try {
    await unwrapVEKFromPairing({
      wrappedPayload: wrappedVek.wrappedPayload,
      iv: wrappedVek.iv,
      pairingKey: pairingKeyB,
      vaultId: 'wrong-vault-id',
      requestId,
      vekVersion: 1,
    });
  } catch (e) {
    aadTamperFailed = true;
  }
  assert(aadTamperFailed, 'Tampering with pairing AAD (wrong vaultId) causes AES-GCM authentication failure');

  // ── 5. Device Identity Key Pairing Signature ──
  console.log('\n--- 5. Testing Pairing Request Digital Signature ---');

  await getOrCreateDeviceIdentityKey();
  const requestorDeviceId = await getDeviceId();
  const requestorIdentityPublicKey = await getDeviceIdentityPublicKey('base64');

  const pairingPayload = {
    requestId: 'req-sign-test-1',
    vaultId: 'vault-uuid-001',
    deviceId: requestorDeviceId,
    deviceName: 'Samsung Galaxy S24',
    ephemeralPublicKey: pubKeyB_Base64,
    requestedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 600000).toISOString(),
  };

  const signature = await signDevicePayload(pairingPayload);
  assert(typeof signature === 'string' && signature.length > 20, 'Device identity key signed pairing request');

  const isSigValid = await verifyDeviceSignature(requestorIdentityPublicKey, pairingPayload, signature);
  assert(isSigValid === true, 'Approver verified Requestor digital signature');

  const tamperedPayload = { ...pairingPayload, deviceName: 'Hacked Device' };
  const isTamperValid = await verifyDeviceSignature(requestorIdentityPublicKey, tamperedPayload, signature);
  assert(isTamperValid === false, 'Tampered pairing request rejected by signature verification');

  // ── 6. VEK Rotation Protocol on Device Revocation ──
  console.log('\n--- 6. Testing VEK Rotation on Device Revocation ---');

  // Setup initial vault with VEK v1 and 2 entries
  const masterPassword = 'MasterPassword123!';
  const initialKeys = await createVaultKeys(masterPassword);

  const vek1 = initialKeys.vek;
  const entry1 = {
    id: 'entry-rot-1',
    type: 'login',
    category: 'cat-finance',
    title: 'Bank 1',
    password: 'PasswordOne1!',
  };
  const entry2 = {
    id: 'entry-rot-2',
    type: 'login',
    category: 'cat-work',
    title: 'Work Email',
    password: 'PasswordTwo2!',
  };

  const enc1 = await encryptEntry(entry1, vek1, 'entry-rot-1', 'login');
  const enc2 = await encryptEntry(entry2, vek1, 'entry-rot-2', 'login');

  await saveEntry({
    id: 'entry-rot-1',
    type: 'login',
    category: 'cat-finance',
    iv: enc1.iv,
    ciphertext: enc1.ciphertext,
    vekVersion: 1,
    syncVersion: 1,
  });

  await saveEntry({
    id: 'entry-rot-2',
    type: 'login',
    category: 'cat-work',
    iv: enc2.iv,
    ciphertext: enc2.ciphertext,
    vekVersion: 1,
    syncVersion: 1,
  });

  // Perform VEK Rotation: generate VEK v2 and re-encrypt all entries
  const vek2 = await generateVEK();
  const allStoredEntries = await getAllEntries();

  let reEncryptedCount = 0;
  for (const entry of allStoredEntries) {
    if (entry.id !== 'entry-rot-1' && entry.id !== 'entry-rot-2') continue;

    const decrypted = await decryptEntry(entry.ciphertext, entry.iv, vek1, entry.id, entry.type);
    const reEnc = await encryptEntry(decrypted, vek2, entry.id, entry.type);

    entry.iv = reEnc.iv;
    entry.ciphertext = reEnc.ciphertext;
    entry.vekVersion = 2;
    entry.syncVersion = (entry.syncVersion || 1) + 1;

    await saveEntry(entry);
    reEncryptedCount++;
  }

  assert(reEncryptedCount === 2, 'Re-encrypted all 2 stored entries under VEK v2');

  // Verify entries decrypt cleanly with VEK v2
  const updatedEntry1 = await getEntryById('entry-rot-1');
  assert(updatedEntry1.vekVersion === 2, 'Entry 1 updated to vekVersion 2');
  assert(updatedEntry1.syncVersion === 2, 'Entry 1 syncVersion incremented to 2');

  const decryptedUnderVek2 = await decryptEntry(updatedEntry1.ciphertext, updatedEntry1.iv, vek2, 'entry-rot-1', 'login');
  assert(decryptedUnderVek2.password === 'PasswordOne1!', 'Entry 1 successfully decrypted under VEK v2');

  // CRITICAL SECURITY CHECK: Old revoked VEK v1 CANNOT decrypt entries encrypted under VEK v2
  let oldVekDecryptFailed = false;
  try {
    await decryptEntry(updatedEntry1.ciphertext, updatedEntry1.iv, vek1, 'entry-rot-1', 'login');
  } catch (e) {
    oldVekDecryptFailed = true;
  }
  assert(oldVekDecryptFailed, 'Revoked VEK v1 strictly fails to decrypt entries re-encrypted under VEK v2');

  // ── 7. Zero-Knowledge Cloud Account Recovery Derivation ──
  console.log('\n--- 7. Testing Zero-Knowledge Cloud Recovery ---');

  const recoveryKey = initialKeys.recoveryKey;
  const normalizedRecoveryKey = parseRecoveryKey(recoveryKey);
  const recoverySalt = generateSalt();

  // 1. Setup cloud recovery: wrap VEK with Recovery Key KEK
  const recoveryKEK = await deriveKEK(normalizedRecoveryKey, recoverySalt);
  const recoveryWrappedVEK = await wrapVEK(vek1, recoveryKEK);

  assert(recoveryWrappedVEK.byteLength === 40, 'VEK wrapped using AES-KW with Recovery KEK (40 bytes)');

  // 2. Recover on new device: unwrap VEK using Recovery Key + recoverySalt
  const recoveryKEKOnNewDevice = await deriveKEK(normalizedRecoveryKey, recoverySalt);
  const recoveredVEK = await unwrapVEK(recoveryWrappedVEK, recoveryKEKOnNewDevice);

  assert(recoveredVEK.algorithm.name === 'AES-GCM', 'Recovered VEK unwrapped successfully on new device');

  // Verify recovered VEK can decrypt original data
  const recoveredDecrypted = await decryptEntry(enc1.ciphertext, enc1.iv, recoveredVEK, 'entry-rot-1', 'login');
  assert(recoveredDecrypted.title === 'Bank 1', 'Recovered VEK decrypted entry title');
  assert(recoveredDecrypted.password === 'PasswordOne1!', 'Recovered VEK decrypted entry password');

  // 3. Incorrect recovery key fails with normalized error
  let wrongRecoveryKeyFailed = false;
  try {
    await unlockWithRecoveryKey(
      'WRONG-KEY00-WRONG-KEY00-WRONG-KEY00-WRONG',
      recoverySalt,
      recoveryWrappedVEK
    );
  } catch (e) {
    wrongRecoveryKeyFailed = (e.message === 'Invalid recovery key');
  }
  assert(wrongRecoveryKeyFailed, 'Incorrect recovery key throws normalized "Invalid recovery key" error');

  // ── Verification Summary ──
  console.log('\n========================================');
  console.log(`Phase 3 Verification Complete: ${passed} Passed, ${failed} Failed`);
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
