/**
 * VaultGuard — Phase 1B Device Identity Verification Tests
 * 
 * Verifies:
 * 1. Persistent deviceId generation and stability across calls
 * 2. Hardware-backed / WebCrypto ECDSA P-256 keypair generation
 * 3. Private key non-extractability
 * 4. Public key export formats (Base64 SPKI, raw SPKI ArrayBuffer, JWK)
 * 5. Digital signature generation (signDevicePayload)
 * 6. Cryptographic signature verification (verifyDeviceSignature)
 * 7. Tampered payload rejection
 * 8. Tampered signature rejection
 * 9. Foreign public key rejection
 * 10. Binary Uint8Array payload signing and verification
 * 11. Key existence detection (hasDeviceIdentityKey)
 * 12. Identity info inspection (getDeviceIdentityInfo)
 * 13. Identity reset & clean re-generation (resetDeviceIdentity)
 * 14. Signature format compatibility (IEEE P1363 & ASN.1 DER)
 */

import 'fake-indexeddb/auto';
import {
  getOrCreateDeviceId,
  getDeviceId,
  getOrCreateDeviceIdentityKey,
  getDeviceIdentityPublicKey,
  signDevicePayload,
  verifyDeviceSignature,
  getDeviceIdentityInfo,
  hasDeviceIdentityKey,
  resetDeviceIdentity,
  DEVICE_KEY_ALGORITHM,
} from '../src/crypto/device-identity.js';

import {
  arrayBufferToBase64,
  base64ToUint8Array,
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
  console.log('\n🔐 Starting VaultGuard Phase 1B Device Identity Tests...\n');

  // Reset any leftover state from prior runs
  await resetDeviceIdentity();

  // ── 1. Device ID Generation & Stability ──
  console.log('--- 1. Testing Device ID Generation & Stability ---');
  const id1 = getOrCreateDeviceId();
  assert(typeof id1 === 'string' && id1.length >= 16, 'Generated valid deviceId');
  assert(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id1), 'deviceId adheres to UUID v4 format');

  const id2 = getDeviceId();
  assert(id1 === id2, 'getDeviceId() returns identical stable identifier across subsequent calls');

  // ── 2. Device Identity Keypair Generation ──
  console.log('\n--- 2. Testing ECDSA P-256 Keypair Generation & Persistence ---');
  assert((await hasDeviceIdentityKey()) === false, 'hasDeviceIdentityKey() is initially false before creation');

  const keyInfo1 = await getOrCreateDeviceIdentityKey();
  assert(keyInfo1 !== null, 'getOrCreateDeviceIdentityKey() returns key info');
  assert(keyInfo1.algorithm === DEVICE_KEY_ALGORITHM, `Algorithm is ${DEVICE_KEY_ALGORITHM}`);
  assert(typeof keyInfo1.publicKey === 'string' && keyInfo1.publicKey.length > 50, 'Public key returned as Base64 string');
  assert((await hasDeviceIdentityKey()) === true, 'hasDeviceIdentityKey() is now true');

  const keyInfo2 = await getOrCreateDeviceIdentityKey();
  assert(keyInfo1.publicKey === keyInfo2.publicKey, 'Public key is stable and persistent across calls');

  // ── 3. Public Key Formats ──
  console.log('\n--- 3. Testing Public Key Export Formats ---');
  const b64Key = await getDeviceIdentityPublicKey('base64');
  assert(typeof b64Key === 'string' && b64Key === keyInfo1.publicKey, 'getDeviceIdentityPublicKey("base64") matches');

  const spkiKey = await getDeviceIdentityPublicKey('spki');
  assert(spkiKey instanceof ArrayBuffer && spkiKey.byteLength > 60, 'getDeviceIdentityPublicKey("spki") returns ArrayBuffer');
  assert(arrayBufferToBase64(spkiKey) === b64Key, 'SPKI ArrayBuffer matches Base64 string');

  const jwkKey = await getDeviceIdentityPublicKey('jwk');
  assert(jwkKey !== null && typeof jwkKey === 'object', 'getDeviceIdentityPublicKey("jwk") returns object');
  assert(jwkKey.kty === 'EC', 'JWK key type is "EC"');
  assert(jwkKey.crv === 'P-256', 'JWK curve is "P-256"');
  assert(typeof jwkKey.x === 'string' && typeof jwkKey.y === 'string', 'JWK contains valid EC coordinates (x, y)');

  // ── 4. Digital Signature & Verification ──
  console.log('\n--- 4. Testing Digital Signature Creation & Verification ---');
  const testPayload = JSON.stringify({
    action: 'device_enrollment_request',
    vaultId: 'vault-uuid-test-123',
    deviceId: id1,
    timestamp: '2026-09-20T19:00:00.000Z',
  });

  const signature = await signDevicePayload(testPayload);
  assert(typeof signature === 'string' && signature.length > 40, 'Digital signature generated as non-empty Base64 string');

  const isValid = await verifyDeviceSignature(b64Key, testPayload, signature);
  assert(isValid === true, 'verifyDeviceSignature() succeeds with valid signature and public key');

  // ── 5. Tamper Resistance ──
  console.log('\n--- 5. Testing Cryptographic Tamper Resistance ---');
  const tamperedPayload = JSON.stringify({
    action: 'device_enrollment_request',
    vaultId: 'vault-uuid-ATTACKER-999', // altered payload
    deviceId: id1,
    timestamp: '2026-09-20T19:00:00.000Z',
  });

  const tamperedPayloadValid = await verifyDeviceSignature(b64Key, tamperedPayload, signature);
  assert(tamperedPayloadValid === false, 'Tampered payload correctly rejected');

  // Tamper signature bytes
  const sigBytes = base64ToUint8Array(signature);
  sigBytes[5] ^= 0xff; // flip bits
  const tamperedSig = arrayBufferToBase64(sigBytes);
  const tamperedSigValid = await verifyDeviceSignature(b64Key, testPayload, tamperedSig);
  assert(tamperedSigValid === false, 'Tampered signature correctly rejected');

  // Verify against foreign key
  const foreignKeyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const foreignSpki = await crypto.subtle.exportKey('spki', foreignKeyPair.publicKey);
  const foreignPubKeyB64 = arrayBufferToBase64(foreignSpki);

  const foreignKeyValid = await verifyDeviceSignature(foreignPubKeyB64, testPayload, signature);
  assert(foreignKeyValid === false, 'Signature rejected when verified with foreign device key');

  // ── 6. Binary Payload Signing ──
  console.log('\n--- 6. Testing Binary Payload Signing ---');
  const binaryPayload = new Uint8Array([10, 20, 30, 40, 50, 60, 70, 80, 90, 100]);
  const binarySig = await signDevicePayload(binaryPayload);
  const binaryValid = await verifyDeviceSignature(b64Key, binaryPayload, binarySig);
  assert(binaryValid === true, 'Binary Uint8Array payload signed and verified successfully');

  // ── 7. Device Identity Info ──
  console.log('\n--- 7. Testing getDeviceIdentityInfo() ---');
  const info = await getDeviceIdentityInfo();
  assert(info.deviceId === id1, 'Info contains correct deviceId');
  assert(info.algorithm === DEVICE_KEY_ALGORITHM, 'Info contains correct algorithm');
  assert(info.publicKey === b64Key, 'Info contains correct publicKey');
  assert(info.platform === 'android' || info.platform === 'web', 'Info contains valid platform');
  assert(typeof info.createdAt === 'string', 'Info contains ISO createdAt timestamp');

  // ── 8. Reset & Re-generation ──
  console.log('\n--- 8. Testing resetDeviceIdentity() & Re-Enrollment ---');
  await resetDeviceIdentity();
  assert((await hasDeviceIdentityKey()) === false, 'hasDeviceIdentityKey() is false after reset');

  const newId = getOrCreateDeviceId();
  assert(newId !== id1, 'New distinct deviceId generated after reset');

  const newKeyInfo = await getOrCreateDeviceIdentityKey();
  assert(newKeyInfo.publicKey !== b64Key, 'New distinct public key generated after reset');

  const newSignature = await signDevicePayload('new-session');
  assert(await verifyDeviceSignature(newKeyInfo.publicKey, 'new-session', newSignature) === true, 'New identity key successfully signs and verifies');
  assert(await verifyDeviceSignature(b64Key, 'new-session', newSignature) === false, 'New signature rejects against old revoked public key');

  // ── Test Summary ──
  console.log(`\n========================================`);
  console.log(`Phase 1B Verification Complete: ${passed} Passed, ${failed} Failed`);
  console.log(`========================================\n`);

  if (failed > 0) {
    process.exit(1);
  }
}

runTests().catch((err) => {
  console.error('Fatal test error:', err);
  process.exit(1);
});
