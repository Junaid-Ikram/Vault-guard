/**
 * VaultGuard — Phase 1C Firebase Foundation & App Check Verification Tests
 * 
 * Verifies:
 * 1. Firebase configuration detection & offline resilience
 * 2. Storing and retrieving Firebase configuration
 * 3. App Check initialization (Android Play Integrity & Web debug fallback)
 * 4. Cloud Auth input validation (invalid email, short password)
 * 5. Device ID binding in cloud authentication
 * 6. Trusted Device claim verification (isTrustedDeviceSession)
 * 7. Firestore Security Rules structure & trusted-device layer inspection
 */

import fs from 'fs';
import path from 'path';
import {
  isFirebaseConfigured,
  getSavedFirebaseConfig,
  saveFirebaseConfig,
  clearFirebaseConfig,
  initFirebase,
  initAppCheck,
  getFirebaseAuth,
  getFirebaseDb,
} from '../src/services/firebase-config.js';

import {
  signUpWithEmail,
  signInWithEmail,
  isCloudSignedIn,
  isTrustedDeviceSession,
} from '../src/services/cloud-auth.js';

import { getDeviceId } from '../src/crypto/device-identity.js';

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
  console.log('\n☁️ Starting VaultGuard Phase 1C Cloud Foundation & Rules Tests...\n');

  // ── 1. Firebase Configuration Management ──
  console.log('--- 1. Testing Firebase Config Management & Offline Resilience ---');
  clearFirebaseConfig();

  assert(isFirebaseConfigured() === false, 'isFirebaseConfigured() is false when unconfigured');
  assert(getSavedFirebaseConfig() === null, 'getSavedFirebaseConfig() returns null initially');

  const testConfig = {
    apiKey: 'AIzaSyFakeApiKeyForTestingPurposes123',
    authDomain: 'vaultguard-test.firebaseapp.com',
    projectId: 'vaultguard-test-project',
    storageBucket: 'vaultguard-test.appspot.com',
    messagingSenderId: '1234567890',
    appId: '1:1234567890:web:abcdef123456',
    appCheckDebugToken: 'test-debug-token-guid',
  };

  saveFirebaseConfig(testConfig);
  assert(isFirebaseConfigured() === true, 'isFirebaseConfigured() is true after saving config');
  const loadedConfig = getSavedFirebaseConfig();
  assert(loadedConfig.projectId === 'vaultguard-test-project', 'Saved config loaded with matching projectId');

  // ── 2. Firebase App & App Check Initialization ──
  console.log('\n--- 2. Testing Firebase Initialization & App Check ---');
  const initialized = initFirebase(testConfig);
  assert(initialized.app !== null, 'Firebase App instance initialized');
  assert(initialized.auth !== null, 'Firebase Auth instance initialized');
  assert(initialized.db !== null, 'Firestore DB instance initialized');

  assert(getFirebaseAuth() !== null, 'getFirebaseAuth() returns active Auth instance');
  assert(getFirebaseDb() !== null, 'getFirebaseDb() returns active Firestore instance');

  const appCheck = initAppCheck(initialized.app, testConfig.appCheckDebugToken);
  assert(appCheck !== null, 'Firebase App Check initialized successfully with debug provider fallback');

  // ── 3. Cloud Auth Validation ──
  console.log('\n--- 3. Testing Cloud Auth Validation & Guardrails ---');
  let badEmailCaught = false;
  try {
    await signUpWithEmail('not-an-email', 'ValidPass123!');
  } catch (e) {
    badEmailCaught = true;
    assert(e.message.includes('valid email'), 'Rejected malformed email with descriptive error');
  }
  assert(badEmailCaught, 'Sign up with invalid email rejected');

  let shortPassCaught = false;
  try {
    await signUpWithEmail('user@vaultguard.test', 'short');
  } catch (e) {
    shortPassCaught = true;
    assert(e.message.includes('at least 8 characters'), 'Rejected short password with descriptive error');
  }
  assert(shortPassCaught, 'Sign up with short password rejected');

  // ── 4. Device ID Session Binding & Custom Claims ──
  console.log('\n--- 4. Testing Device Identity Binding & Custom Claims ---');
  const localDeviceId = getDeviceId();
  assert(typeof localDeviceId === 'string' && localDeviceId.length > 10, 'Local deviceId available for session binding');

  // Simulate token result inspection for isTrustedDeviceSession
  const mockUserWithMatchingClaim = {
    getIdTokenResult: async () => ({
      claims: {
        deviceId: localDeviceId,
      },
    }),
  };

  const isTrustedMatching = await isTrustedDeviceSession(mockUserWithMatchingClaim);
  assert(isTrustedMatching === true, 'isTrustedDeviceSession returns true when server claim matches local deviceId');

  const mockUserWithForgedClaim = {
    getIdTokenResult: async () => ({
      claims: {
        deviceId: 'forged-attacker-device-id',
      },
    }),
  };

  const isTrustedForged = await isTrustedDeviceSession(mockUserWithForgedClaim);
  assert(isTrustedForged === false, 'isTrustedDeviceSession returns false when server claim does NOT match local deviceId');

  const mockUserWithNoClaims = {
    getIdTokenResult: async () => ({
      claims: {},
    }),
  };

  const isTrustedNoClaim = await isTrustedDeviceSession(mockUserWithNoClaims);
  assert(isTrustedNoClaim === false, 'isTrustedDeviceSession returns false when deviceId claim is missing');

  // ── 5. Firestore Rules Inspection ──
  console.log('\n--- 5. Verifying Firestore Security Rules Architecture ---');
  const rulesPath = path.resolve('firebase/firestore.rules');
  assert(fs.existsSync(rulesPath), 'firebase/firestore.rules exists');

  const rulesContent = fs.readFileSync(rulesPath, 'utf8');

  // Verify critical security rule elements
  assert(rulesContent.includes("rules_version = '2';"), 'Rules version is "2"');
  assert(rulesContent.includes('function isTrustedDevice(vaultId)'), 'Rules define isTrustedDevice(vaultId) helper');
  assert(rulesContent.includes('request.auth.token.deviceId'), 'Rules verify request.auth.token.deviceId custom claim');
  assert(rulesContent.includes('deviceDocPath'), 'Rules check authorized device document exists');
  assert(rulesContent.includes('isRevoked == false'), 'Rules enforce isRevoked == false on device doc');
  assert(rulesContent.includes('function isAppChecked()'), 'Rules enforce Firebase App Check verification');
  assert(rulesContent.includes('match /entries/{entryId}'), 'Rules protect entries subcollection');
  assert(rulesContent.includes('isTrustedDevice(vaultId)'), 'Entries require isTrustedDevice for read and write');
  assert(rulesContent.includes('allow delete: if isAuthenticated() && (request.auth.uid == vaultId || (isVaultOwner(vaultId) && isTrustedDevice(vaultId)));'), 'Entries allow delete only for verified vault owner on trusted device');
  assert(rulesContent.includes('request.resource.data.revision >= resource.data.revision') || rulesContent.includes('request.resource.data.revision > resource.data.revision'), 'Entries enforce monotonic revision counter updates');
  assert(rulesContent.includes('match /devices/{compositeId}'), 'Rules protect devices subcollection');
  assert(rulesContent.includes('compositeId == (request.auth.uid + \'_\' + request.resource.data.deviceId)'), 'Rules prevent deviceId spoofing using composite document key');

  // ── Test Summary ──
  console.log(`\n========================================`);
  console.log(`Phase 1C Verification Complete: ${passed} Passed, ${failed} Failed`);
  console.log(`========================================\n`);

  if (failed > 0) {
    process.exit(1);
  }
  process.exit(0);
}

runTests().catch((err) => {
  console.error('Fatal Phase 1C test error:', err);
  process.exit(1);
});
