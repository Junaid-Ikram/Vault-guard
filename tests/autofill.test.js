/**
 * VaultGuard — Android AutoFill & AutoSave Verification Tests (autofill.test.js)
 * 
 * Verifies all specifications for Android AutoFill:
 * 1. Exact Android package matching (e.g. com.instagram.android)
 * 2. Strict application isolation (Instagram credentials NEVER returned for Facebook)
 * 3. Multi-account retrieval and selection for the same package
 * 4. Arbitrary/custom package support (not limited to hardcoded list)
 * 5. Digital Asset Links domain association matching
 * 6. Direct DOM field filling without clipboard dependency
 * 7. Auto-Save new credentials on signup/login with AES-GCM encryption
 */

import 'fake-indexeddb/auto';
import { createVault, getActiveVEK, lockVault } from '../src/services/vault.js';
import { saveEntry, getAllEntries, getSyncQueue, wipeAllVaultData } from '../src/db/database.js';
import { encryptEntry } from '../src/crypto/encryption.js';
import { updateIndexEntry, buildSearchIndex } from '../src/services/search.js';
import {
  matchCredentialsForAutofill,
  retrieveCredentialForAutofill,
  fillFormFields,
  autoSaveCredential,
  detectPackageFromInput,
  extractDomain,
  getAppInfo,
  getAppNameFromPackage,
} from '../src/services/autofill.js';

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

async function runTests() {
  console.log('\n📱 Starting VaultGuard Android AutoFill & AutoSave Tests...\n');

  await wipeAllVaultData();
  await createVault('MasterAutoFillKey2026!');
  const vek = getActiveVEK();

  // ── Step 1: Package & Domain Helpers ──
  console.log('--- 1. Testing Domain Extraction & Package Auto-Detection ---');
  assert(extractDomain('https://www.instagram.com/accounts/login/') === 'instagram.com', 'Normalized domain from full URL');
  assert(extractDomain('http://m.facebook.com') === 'facebook.com', 'Normalized domain from mobile subdomain');
  assert(detectPackageFromInput('Instagram') === 'com.instagram.android', 'Auto-detected package from title "Instagram"');
  assert(detectPackageFromInput('', 'https://x.com/login') === 'com.twitter.android', 'Auto-detected package from domain "x.com"');
  assert(detectPackageFromInput('com.mycustom.app') === 'com.mycustom.app', 'Preserved explicit custom package identifier');
  assert(getAppNameFromPackage('com.instagram.android') === 'Instagram', 'Resolved friendly app name "Instagram"');
  assert(getAppNameFromPackage('com.spotify.music') === 'Spotify', 'Resolved friendly app name "Spotify"');
  assert(getAppInfo('com.instagram.android')?.name === 'Instagram', 'Resolved app info by package ID');
  assert(getAppInfo('Netflix')?.packageId === 'com.netflix.mediaclient', 'Resolved app info by friendly name');
  assert(detectPackageFromInput('fiver') === 'com.fiverr.fiverr', 'Auto-detected Fiverr from partial "fiver"');
  assert(detectPackageFromInput('Fiverr') === 'com.fiverr.fiverr', 'Auto-detected Fiverr from title "Fiverr"');
  assert(detectPackageFromInput('', 'https://www.fiverr.com') === 'com.fiverr.fiverr', 'Auto-detected Fiverr from domain "fiverr.com"');
  assert(detectPackageFromInput('AcmeBank') === 'com.acmebank.acmebank', 'Auto-mapped unlisted custom app "AcmeBank"');

  // ── Step 2: Multi-Account Creation for Instagram ──
  console.log('\n--- 2. Setting up Credentials (2 Instagram Accounts, 1 Gmail Account, 1 Custom App Account) ---');

  // Account 1: Instagram Personal
  const insta1Id = crypto.randomUUID();
  const insta1Payload = {
    title: 'Instagram Personal',
    username: 'user1@example.com',
    password: 'InstaUser1Secret!',
    androidPackage: 'com.instagram.android',
    url: 'https://instagram.com',
  };
  const enc1 = await encryptEntry(insta1Payload, vek, insta1Id, 'login');
  await saveEntry({
    id: insta1Id,
    type: 'login',
    iv: enc1.iv,
    ciphertext: enc1.ciphertext,
    androidPackage: 'com.instagram.android',
    category: 'cat-social',
    isFavorite: true,
  });
  updateIndexEntry(insta1Id, 'login', 'cat-social', true, insta1Payload);

  // Account 2: Instagram Work (Same package: com.instagram.android)
  const insta2Id = crypto.randomUUID();
  const insta2Payload = {
    title: 'Instagram Work',
    username: 'user2@example.com',
    password: 'InstaUser2Secret!',
    androidPackage: 'com.instagram.android',
    url: 'https://instagram.com',
  };
  const enc2 = await encryptEntry(insta2Payload, vek, insta2Id, 'login');
  await saveEntry({
    id: insta2Id,
    type: 'login',
    iv: enc2.iv,
    ciphertext: enc2.ciphertext,
    androidPackage: 'com.instagram.android',
    category: 'cat-social',
    isFavorite: false,
  });
  updateIndexEntry(insta2Id, 'login', 'cat-social', false, insta2Payload);

  // Account 3: Gmail
  const gmailId = crypto.randomUUID();
  const gmailPayload = {
    title: 'Gmail Account',
    username: 'alex.chen@gmail.com',
    password: 'GmailPassword456!',
    androidPackage: 'com.google.android.gm',
    url: 'https://mail.google.com',
  };
  const enc3 = await encryptEntry(gmailPayload, vek, gmailId, 'login');
  await saveEntry({
    id: gmailId,
    type: 'login',
    iv: enc3.iv,
    ciphertext: enc3.ciphertext,
    androidPackage: 'com.google.android.gm',
    category: 'cat-email',
    isFavorite: false,
  });
  updateIndexEntry(gmailId, 'login', 'cat-email', false, gmailPayload);

  // Account 4: Custom Enterprise App (Dynamic / arbitrary package)
  const customId = crypto.randomUUID();
  const customPayload = {
    title: 'Enterprise Internal Portal',
    username: 'emp_9921',
    password: 'EnterpriseToken789!',
    androidPackage: 'com.internal.enterprise.portal',
    url: 'https://portal.internal.company.net',
  };
  const enc4 = await encryptEntry(customPayload, vek, customId, 'login');
  await saveEntry({
    id: customId,
    type: 'login',
    iv: enc4.iv,
    ciphertext: enc4.ciphertext,
    androidPackage: 'com.internal.enterprise.portal',
    category: 'cat-work',
    isFavorite: false,
  });
  updateIndexEntry(customId, 'login', 'cat-work', false, customPayload);

  // ── Step 3: Multi-Account AutoFill Retrieval for Instagram ──
  console.log('\n--- 3. Testing Package AutoFill Matching & Multi-Account Retrieval ---');
  const instaMatches = matchCredentialsForAutofill({ packageId: 'com.instagram.android' });
  assert(instaMatches.length === 2, 'Exactly 2 matching accounts returned for com.instagram.android');
  assert(instaMatches.some((m) => m.username === 'user1@example.com'), 'Found Account 1 (user1@example.com)');
  assert(instaMatches.some((m) => m.username === 'user2@example.com'), 'Found Account 2 (user2@example.com)');

  // Verify security: No plaintext password in returned matched summaries
  assert(instaMatches[0].password === undefined, 'Security: Plaintext password is not exposed in AutoFill summary');

  // Verify Google Sign-In aliasing: com.google.android.gms matches saved Gmail credential
  const googleSignInMatches = matchCredentialsForAutofill({ packageId: 'com.google.android.gms' });
  assert(googleSignInMatches.length === 1, 'Google Sign-In package com.google.android.gms matches 1 Gmail account');
  assert(googleSignInMatches[0].username === 'alex.chen@gmail.com', 'Google Sign-In matched correct Gmail username');

  // ── Step 4: Strict Application Isolation ──
  console.log('\n--- 4. Testing Strict Application Isolation ---');
  // AutoFill request from Facebook: Must NOT show Instagram, Gmail, or Custom portal!
  const facebookMatches = matchCredentialsForAutofill({ packageId: 'com.facebook.katana' });
  assert(facebookMatches.length === 0, 'Zero credentials returned for com.facebook.katana (Strict Isolation Verified)');

  // AutoFill request from unrelated app com.twitter.android: Must return 0
  const twitterMatches = matchCredentialsForAutofill({ packageId: 'com.twitter.android' });
  assert(twitterMatches.length === 0, 'Zero credentials returned for com.twitter.android (Strict Isolation Verified)');

  // ── Step 5: Arbitrary / Custom Application Matching ──
  console.log('\n--- 5. Testing Arbitrary / Custom Android Package Matching ---');
  const customMatches = matchCredentialsForAutofill({ packageId: 'com.internal.enterprise.portal' });
  assert(customMatches.length === 1, 'Matched arbitrary enterprise package without pre-defined hardcoding');
  assert(customMatches[0].username === 'emp_9921', 'Matched correct custom app username');

  // Test matching unlisted/arbitrary app by Title / Token (e.g. user created entry with title "fiver freelance")
  const fiverrEntryId = crypto.randomUUID();
  const fiverrPayload = {
    title: 'fiver freelance',
    username: 'freelancer_pro',
    password: 'FiverrPassword123!',
    url: 'https://www.fiverr.com',
  };
  const fiverrEnc = await encryptEntry(fiverrPayload, vek, fiverrEntryId, 'login');
  await saveEntry({
    id: fiverrEntryId,
    type: 'login',
    iv: fiverrEnc.iv,
    ciphertext: fiverrEnc.ciphertext,
    category: 'cat-work',
  });
  updateIndexEntry(fiverrEntryId, 'login', 'cat-work', false, fiverrPayload);

  const fiverrMatches = matchCredentialsForAutofill({ packageId: 'com.fiverr.fiverr' });
  assert(fiverrMatches.length >= 1, 'Auto-matched Fiverr Android app to entry created with title "fiver freelance"');
  assert(fiverrMatches[0].username === 'freelancer_pro', 'Matched correct username for unlisted/token-matched app');

  // ── Step 6: Website Domain Association ──
  console.log('\n--- 6. Testing Digital Asset Links & Web Domain Matching ---');
  const webMatches = matchCredentialsForAutofill({ domain: 'instagram.com' });
  assert(webMatches.length === 2, 'Web browser login on instagram.com matched both accounts');

  // ── Step 7: Credential Decryption & Direct Field Filling ──
  console.log('\n--- 7. Testing Credential Retrieval & Direct Field Filling ---');
  const fullCred = await retrieveCredentialForAutofill(insta1Id, vek);
  assert(fullCred.username === 'user1@example.com', 'Decrypted username matches');
  assert(fullCred.password === 'InstaUser1Secret!', 'Decrypted password matches');

  // Simulate DOM inputs
  const fakeUsernameInput = { value: '', events: [], dispatchEvent(e) { this.events.push(e.type); } };
  const fakePasswordInput = { value: '', events: [], dispatchEvent(e) { this.events.push(e.type); } };

  const fillSuccess = fillFormFields(
    { usernameInput: fakeUsernameInput, passwordInput: fakePasswordInput },
    fullCred
  );
  assert(fillSuccess === true, 'fillFormFields returned true');
  assert(fakeUsernameInput.value === 'user1@example.com', 'Username input directly populated');
  assert(fakePasswordInput.value === 'InstaUser1Secret!', 'Password input directly populated');
  assert(fakeUsernameInput.events.includes('input') && fakeUsernameInput.events.includes('change'), 'Dispatched input and change DOM events');

  // ── Step 8: Auto-Save New Credential on Signup ──
  console.log('\n--- 8. Testing Auto-Save New Account on Signup ---');
  const saveResult = await autoSaveCredential({
    packageId: 'com.spotify.music',
    username: 'new_music_fan@spotify.org',
    password: 'SuperFreshPassword99!',
    vek,
  });

  assert(saveResult.id !== undefined, 'Auto-saved credential received new UUID');
  assert(saveResult.isUpdate === false, 'Marked as new account creation');

  // Verify that subsequent AutoFill request for Spotify now immediately matches this new account
  const spotifyMatches = matchCredentialsForAutofill({ packageId: 'com.spotify.music' });
  assert(spotifyMatches.length === 1, 'Auto-saved account immediately available for AutoFill');
  assert(spotifyMatches[0].username === 'new_music_fan@spotify.org', 'Matching account username verified');

  // Verify that it is stored encrypted in database
  const allDb = await getAllEntries();
  const spotifyDbRecord = allDb.find((r) => r.id === saveResult.id);
  assert(spotifyDbRecord !== undefined, 'Record persisted in IndexedDB entries store');
  assert(spotifyDbRecord.ciphertext !== undefined, 'Record has encrypted ciphertext');
  assert(spotifyDbRecord.iv !== undefined, 'Record has cryptographic IV');
  assert(JSON.stringify(spotifyDbRecord).includes('SuperFreshPassword99!') === false, 'Security: Zero plaintext password in database');

  // Verify AutoSave atomically enqueues the new credential into sync_queue for Cloud Sync
  const queuedOps = await getSyncQueue();
  assert(queuedOps.some((op) => op.entityId === saveResult.id && op.operation === 'create'), 'Auto-saved credential enqueued in sync_queue for Cloud Sync');

  // Verify X / Twitter domain aliasing without single-letter substring leaks into unrelated apps
  await autoSaveCredential({
    url: 'https://x.com',
    username: 'x_handle',
    password: 'XSecretPassword123!',
    title: 'X Account',
    vek,
  });
  assert(matchCredentialsForAutofill({ packageId: 'com.twitter.android' }).some((m) => m.username === 'x_handle'), 'x.com login matches com.twitter.android');
  assert(matchCredentialsForAutofill({ packageId: 'com.netflix.mediaclient' }).length === 0, 'x.com login never leaks to com.netflix.mediaclient');

  // ── Summary ──
  console.log('\n========================================');
  console.log(`AutoFill Verification Complete: ${passed} Passed, ${failed} Failed`);
  console.log('========================================\n');

  if (failed > 0) {
    process.exit(1);
  }
}

runTests().catch((err) => {
  console.error('AutoFill test error:', err);
  process.exit(1);
});
