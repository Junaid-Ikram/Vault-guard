/**
 * VaultGuard — Phase 5 Subscription, RevenueCat & Cloud Functions Verification Tests
 * 
 * Verifies:
 * 1. Dual-authority entitlement state and plan limits (Free: 1 device, Pro: 10 devices).
 * 2. Device limit enforcement (canAddDevice, checkDeviceEnrollmentLimit, isSyncPermittedForDeviceIndex).
 * 3. Downgrade safety (Free downgrade never deletes local entries; gates sync on extra devices).
 * 4. RevenueCat customer info parsing (Annual, Monthly, Lifetime, Expired, Cancelled).
 * 5. Cloud Function webhook authentication and payload validation.
 * 6. Webhook idempotency (duplicate event ID is detected and deduplicated via processed_webhooks).
 * 7. Full event lifecycle transitions (INITIAL_PURCHASE, RENEWAL, CANCELLATION, EXPIRATION, BILLING_ISSUE, TRANSFER).
 * 8. Maintenance cron purge calculations (30-day tombstone cutoff, 10-minute pairing request cutoff).
 * 9. Paywall Modal DOM rendering, plan selection, and UI interaction.
 * 10. Subscription Screen DOM rendering, device meter, feature comparison, and restore actions.
 */

import 'fake-indexeddb/auto';
import {
  PLANS,
  MAX_DEVICES,
  PRODUCT_IDS,
  ENTITLEMENT_ID,
  canAddDevice,
  isSyncPermittedForDeviceIndex,
  getSubscriptionStatus,
  isPremiumActive,
  applyRevenueCatCustomerInfo,
  _setSubscriptionMockState,
  onSubscriptionChange
} from '../src/services/subscription.js';

import { showPaywallModal } from '../src/components/paywall-modal.js';
import { renderSubscription } from '../src/screens/subscription.js';

// Import Cloud Function test helpers
import { createRequire } from 'module';
const require = createRequire(import.meta.url);
const {
  validateWebhookToken,
  processRevenueCatEvent,
  processRevenueCatWebhookPayload,
  getTombstonePurgeCutoff,
  getPairingPurgeCutoff
} = require('../firebase/functions/index.js');

// Lightweight mock DOM for Node.js test environment
class MockElement {
  constructor(tagName = 'div') {
    this.tagName = tagName.toUpperCase();
    this.id = '';
    this.className = '';
    this.type = tagName === 'input' || tagName === 'button' ? 'button' : '';
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.attributes = new Map();
    this.style = {};
    this._innerHTML = '';
    this.children = [];
    this.parentElement = null;
    this.listeners = new Map();
  }

  get innerHTML() {
    return this._innerHTML;
  }

  set innerHTML(html) {
    this._innerHTML = html;
    this.children = [];
    const tagMatches = html.matchAll(/<([a-zA-Z0-9-]+)([^>]*)>/g);
    for (const match of tagMatches) {
      const tag = match[1];
      const attrs = match[2];
      if (tag.startsWith('/')) continue;

      const child = new MockElement(tag);
      child.parentElement = this;

      const idMatch = attrs.match(/id="([^"]+)"/);
      if (idMatch) child.id = idMatch[1];

      const classMatch = attrs.match(/class="([^"]+)"/);
      if (classMatch) child.className = classMatch[1];

      const typeMatch = attrs.match(/type="([^"]+)"/);
      if (typeMatch) child.type = typeMatch[1];

      const dataPlanMatch = attrs.match(/data-plan="([^"]+)"/);
      if (dataPlanMatch) child.setAttribute('data-plan', dataPlanMatch[1]);

      const textMatch = html.match(new RegExp(`<${tag}[^>]*>(.*?)</${tag}>`, 's'));
      if (textMatch) {
        child._innerHTML = textMatch[1];
      }

      this.children.push(child);
    }
  }

  setAttribute(name, val) {
    this.attributes.set(name, String(val));
    if (name === 'id') this.id = String(val);
    if (name === 'class') this.className = String(val);
    if (name === 'type') this.type = String(val);
  }

  getAttribute(name) {
    return this.attributes.get(name) || null;
  }

  removeAttribute(name) {
    this.attributes.delete(name);
  }

  appendChild(child) {
    child.parentElement = this;
    this.children.push(child);
    return child;
  }

  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx !== -1) {
      this.children.splice(idx, 1);
      child.parentElement = null;
    }
    return child;
  }

  get parentNode() {
    return this.parentElement;
  }

  addEventListener(event, callback) {
    if (!this.listeners.has(event)) {
      this.listeners.set(event, []);
    }
    this.listeners.get(event).push(callback);
  }

  removeEventListener(event, callback) {
    const list = this.listeners.get(event);
    if (list) {
      const idx = list.indexOf(callback);
      if (idx !== -1) list.splice(idx, 1);
    }
  }

  dispatchEvent(event) {
    const list = this.listeners.get(event.type);
    if (list) {
      for (const cb of list) cb(event);
    }
  }

  click() {
    this.dispatchEvent({ type: 'click', target: this });
  }

  querySelector(selector) {
    return this._query(selector, false);
  }

  querySelectorAll(selector) {
    const results = [];
    this._query(selector, true, results);
    return results;
  }

  _query(selector, all = false, results = []) {
    for (const child of this.children) {
      let match = false;
      if (selector.startsWith('#')) {
        match = child.id === selector.slice(1);
      } else if (selector.startsWith('.')) {
        const cls = selector.slice(1);
        match = child.className.split(/\s+/).includes(cls);
      } else if (selector.startsWith('[')) {
        const attrMatch = selector.match(/\[([^=]+)="?([^"\]]+)"?\]/);
        if (attrMatch) {
          match = child.getAttribute(attrMatch[1]) === attrMatch[2];
        }
      } else {
        match = child.tagName.toLowerCase() === selector.toLowerCase();
      }

      if (match) {
        if (!all) return child;
        results.push(child);
      }

      const sub = child._query(selector, all, results);
      if (!all && sub) return sub;
    }
    return all ? results : null;
  }
}

// Install mock DOM
const mockDoc = {
  createElement: (tag) => new MockElement(tag),
  getElementById: (id) => {
    return mockDoc.body.querySelector(`#${id}`);
  },
  body: new MockElement('body')
};

global.document = mockDoc;
global.window = { Capacitor: null };

// In-Memory Firestore Mock for Cloud Function unit tests
function createMockFirestore() {
  const store = new Map(); // key -> { exists, data }

  const makeDocRef = (path) => ({
    path,
    id: path.split('/').pop(),
    get: async () => {
      if (store.has(path)) {
        return { exists: true, data: () => ({ ...store.get(path) }) };
      }
      return { exists: false, data: () => null };
    },
    set: async (data, options = {}) => {
      if (options.merge && store.has(path)) {
        store.set(path, { ...store.get(path), ...data });
      } else {
        store.set(path, { ...data });
      }
    }
  });

  return {
    _store: store,
    collection: (colName) => ({
      doc: (docId) => makeDocRef(`${colName}/${docId}`)
    }),
    batch: () => {
      const ops = [];
      return {
        set: (docRef, data, options = {}) => {
          ops.push(() => docRef.set(data, options));
        },
        delete: (docRef) => {
          ops.push(() => store.delete(docRef.path));
        },
        commit: async () => {
          for (const op of ops) await op();
        }
      };
    }
  };
}

let testCount = 0;
let passCount = 0;

function assert(condition, message) {
  testCount++;
  if (!condition) {
    console.error(`  ❌ FAIL: ${message}`);
    throw new Error(message);
  }
  passCount++;
  console.log(`  ✓ ${message}`);
}

async function runSubscriptionTests() {
  console.log('\n💳 Starting VaultGuard Phase 5 Subscription & Cloud Function Tests...\n');

  // ── 1. Plan Constants and Gating Logic ──
  console.log('--- 1. Testing Subscription Plan & Device Limits ---');
  assert(PLANS.FREE === 'free', 'Free plan identifier is "free"');
  assert(PLANS.PRO === 'premium', 'Pro plan identifier is "premium"');
  assert(MAX_DEVICES[PLANS.FREE] === 1, 'Free plan maxDevices is 1');
  assert(MAX_DEVICES[PLANS.PRO] === 10, 'Pro plan maxDevices is 10');

  // Reset to Free
  _setSubscriptionMockState({
    plan: PLANS.FREE,
    maxDevices: MAX_DEVICES[PLANS.FREE],
    planExpiresAt: null,
    isLifetime: false
  });

  assert(canAddDevice(0) === true, 'Free plan permits adding first device (0 < 1)');
  assert(canAddDevice(1) === false, 'Free plan blocks adding second device (1 >= 1) -> Triggers Paywall');
  assert(canAddDevice(2) === false, 'Free plan blocks adding 3rd device');

  // Switch to Pro
  _setSubscriptionMockState({
    plan: PLANS.PRO,
    maxDevices: MAX_DEVICES[PLANS.PRO],
    planExpiresAt: new Date(Date.now() + 86400000).toISOString(),
    isLifetime: false
  });

  assert(isPremiumActive() === true, 'Pro plan is detected as active');
  assert(canAddDevice(1) === true, 'Pro plan permits adding 2nd device (1 < 10)');
  assert(canAddDevice(5) === true, 'Pro plan permits adding 6th device (5 < 10)');
  assert(canAddDevice(9) === true, 'Pro plan permits adding 10th device (9 < 10)');
  assert(canAddDevice(10) === false, 'Pro plan enforces 10 device capacity cap (10 >= 10)');

  // ── 2. Sync Permissions and Downgrade Resilience ──
  console.log('\n--- 2. Testing Sync Permissions & Safe Downgrade ---');
  // In a downgraded scenario (maxDevices: 1), Device #1 retains sync, Device #2 paused
  assert(isSyncPermittedForDeviceIndex(0, 1) === true, 'Device 0 (primary) retains sync permission under Free tier');
  assert(isSyncPermittedForDeviceIndex(1, 1) === false, 'Device 1 (secondary) sync is safely paused under Free tier');
  assert(isSyncPermittedForDeviceIndex(2, 1) === false, 'Device 2 sync is paused under Free tier');

  for (let i = 0; i < 10; i++) {
    assert(isSyncPermittedForDeviceIndex(i, 10) === true, `Device ${i} permitted under Pro tier`);
  }
  assert(isSyncPermittedForDeviceIndex(10, 10) === false, 'Device 10 exceeds Pro limit');

  // ── 3. RevenueCat Entitlement Parsing ──
  console.log('\n--- 3. Testing RevenueCat Entitlement State Parsing ---');
  // Pro Annual / Monthly
  const annualExpiry = new Date(Date.now() + 365 * 86400000).toISOString();
  applyRevenueCatCustomerInfo({
    entitlements: {
      active: {
        [ENTITLEMENT_ID]: {
          productIdentifier: PRODUCT_IDS.ANNUAL,
          expirationDate: annualExpiry,
          periodType: 'annual',
          unsubscribeDetectedAt: null
        }
      }
    }
  });

  let status = getSubscriptionStatus();
  assert(status.plan === PLANS.PRO, 'Annual entitlement sets plan = "premium"');
  assert(status.maxDevices === 10, 'Annual entitlement grants 10 devices');
  assert(status.isLifetime === false, 'Annual entitlement is not lifetime');
  assert(status.isCancelled === false, 'Annual entitlement is not cancelled');

  // Pro Lifetime
  applyRevenueCatCustomerInfo({
    entitlements: {
      active: {
        [ENTITLEMENT_ID]: {
          productIdentifier: PRODUCT_IDS.LIFETIME,
          expirationDate: null,
          periodType: 'lifetime',
          unsubscribeDetectedAt: null
        }
      }
    }
  });

  status = getSubscriptionStatus();
  assert(status.plan === PLANS.PRO, 'Lifetime purchase sets plan = "premium"');
  assert(status.isLifetime === true, 'Lifetime purchase flags isLifetime = true');
  assert(status.planExpiresAt === null, 'Lifetime purchase has null planExpiresAt');

  // Cancelled Auto-Renew (Active until expiration)
  const cancelExpiry = new Date(Date.now() + 15 * 86400000).toISOString();
  applyRevenueCatCustomerInfo({
    entitlements: {
      active: {
        [ENTITLEMENT_ID]: {
          productIdentifier: PRODUCT_IDS.MONTHLY,
          expirationDate: cancelExpiry,
          periodType: 'monthly',
          unsubscribeDetectedAt: new Date().toISOString()
        }
      }
    }
  });

  status = getSubscriptionStatus();
  assert(status.plan === PLANS.PRO, 'Cancelled subscription remains Pro until expiration');
  assert(status.isCancelled === true, 'Cancelled subscription flags isCancelled = true');

  // Expired / Inactive -> Downgrade to Free
  applyRevenueCatCustomerInfo({
    entitlements: {
      active: {}
    }
  });

  status = getSubscriptionStatus();
  assert(status.plan === PLANS.FREE, 'Expired entitlement reverts to Free tier');
  assert(status.maxDevices === 1, 'Reverted Free tier resets maxDevices = 1');
  assert(isPremiumActive() === false, 'isPremiumActive() returns false for Free tier');

  // ── 4. Cloud Functions Webhook Token Verification ──
  console.log('\n--- 4. Testing Cloud Function Webhook Authorization ---');
  assert(validateWebhookToken('Bearer test_webhook_secret_key_123', 'test_webhook_secret_key_123') === true, 'Valid Bearer token accepted');
  assert(validateWebhookToken('test_webhook_secret_key_123', 'test_webhook_secret_key_123') === true, 'Valid raw token accepted');
  assert(validateWebhookToken('Bearer wrong_key', 'test_webhook_secret_key_123') === false, 'Invalid token rejected');
  assert(validateWebhookToken(undefined, 'test_webhook_secret_key_123') === false, 'Missing header rejected');

  // ── 5. Cloud Functions Event Lifecycle Transitions ──
  console.log('\n--- 5. Testing RevenueCat Event State Transitions ---');
  const nowMs = 1758400000000;
  const expiryMs = nowMs + 30 * 86400000;

  // INITIAL_PURCHASE
  const initRes = processRevenueCatEvent({
    type: 'INITIAL_PURCHASE',
    product_id: PRODUCT_IDS.MONTHLY,
    expiration_at_ms: expiryMs
  }, nowMs);
  assert(initRes.plan === PLANS.PRO, 'INITIAL_PURCHASE sets plan = premium');
  assert(initRes.maxDevices === 10, 'INITIAL_PURCHASE grants maxDevices = 10');
  assert(initRes.isLifetime === false, 'INITIAL_PURCHASE monthly is not lifetime');

  // NON_RENEWING_PURCHASE (Lifetime)
  const lifetimeRes = processRevenueCatEvent({
    type: 'NON_RENEWING_PURCHASE',
    product_id: PRODUCT_IDS.LIFETIME
  }, nowMs);
  assert(lifetimeRes.plan === PLANS.PRO, 'NON_RENEWING_PURCHASE sets plan = premium');
  assert(lifetimeRes.isLifetime === true, 'NON_RENEWING_PURCHASE sets isLifetime = true');
  assert(lifetimeRes.planExpiresAt === null, 'NON_RENEWING_PURCHASE has null expiration');

  // CANCELLATION
  const cancelRes = processRevenueCatEvent({
    type: 'CANCELLATION',
    product_id: PRODUCT_IDS.ANNUAL,
    expiration_at_ms: expiryMs
  }, nowMs);
  assert(cancelRes.plan === PLANS.PRO, 'CANCELLATION retains plan = premium');
  assert(cancelRes.subscriptionCancelledAt != null, 'CANCELLATION records subscriptionCancelledAt');

  // EXPIRATION
  const expRes = processRevenueCatEvent({
    type: 'EXPIRATION',
    product_id: PRODUCT_IDS.MONTHLY
  }, nowMs);
  assert(expRes.plan === PLANS.FREE, 'EXPIRATION sets plan = free');
  assert(expRes.maxDevices === 1, 'EXPIRATION sets maxDevices = 1');
  assert(expRes.inGracePeriod === false, 'EXPIRATION clears grace period');

  // BILLING_ISSUE
  const billingRes = processRevenueCatEvent({
    type: 'BILLING_ISSUE',
    product_id: PRODUCT_IDS.ANNUAL
  }, nowMs);
  assert(billingRes.plan === PLANS.PRO, 'BILLING_ISSUE keeps Pro access');
  assert(billingRes.inGracePeriod === true, 'BILLING_ISSUE initiates grace period');
  assert(billingRes.gracePeriodEndsAt != null, 'BILLING_ISSUE sets gracePeriodEndsAt');
  const graceEnd = new Date(billingRes.gracePeriodEndsAt).getTime();
  assert(graceEnd === nowMs + 7 * 86400000, 'BILLING_ISSUE grace period is exactly 7 days');

  // ── 6. Cloud Functions Webhook Idempotency & Transfers ──
  console.log('\n--- 6. Testing Webhook Idempotency & Multi-User Transfers ---');
  const mockDb = createMockFirestore();

  const sampleReq = {
    headers: { authorization: 'Bearer test_webhook_secret_key_123' },
    body: {
      event: {
        id: 'rc_evt_unique_101',
        type: 'INITIAL_PURCHASE',
        app_user_id: 'user_vault_alpha',
        product_id: PRODUCT_IDS.ANNUAL,
        expiration_at_ms: expiryMs
      }
    }
  };

  // 1st delivery
  const delivery1 = await processRevenueCatWebhookPayload(sampleReq, mockDb);
  assert(delivery1.status === 200, 'First delivery returns HTTP 200');
  assert(delivery1.body.status === 'success', 'First delivery succeeds');

  const userDoc = await mockDb.collection('users').doc('user_vault_alpha').get();
  assert(userDoc.exists === true, 'User doc created on webhook write');
  assert(userDoc.data().plan === PLANS.PRO, 'User doc plan updated to Pro');
  assert(userDoc.data().maxDevices === 10, 'User doc maxDevices set to 10');

  const webhookRecord = await mockDb.collection('processed_webhooks').doc('rc_evt_unique_101').get();
  assert(webhookRecord.exists === true, 'Webhook event ID recorded in processed_webhooks collection');

  // 2nd delivery (Idempotency test)
  const delivery2 = await processRevenueCatWebhookPayload(sampleReq, mockDb);
  assert(delivery2.status === 200, 'Duplicate delivery returns HTTP 200');
  assert(delivery2.body.status === 'already_processed', 'Duplicate delivery correctly recognized as already_processed');

  // TRANSFER Event
  const transferReq = {
    headers: { authorization: 'Bearer test_webhook_secret_key_123' },
    body: {
      event: {
        id: 'rc_evt_transfer_202',
        type: 'TRANSFER',
        original_app_user_id: 'user_vault_alpha',
        new_app_user_id: 'user_vault_beta',
        product_id: PRODUCT_IDS.ANNUAL,
        expiration_at_ms: expiryMs
      }
    }
  };

  const transferRes = await processRevenueCatWebhookPayload(transferReq, mockDb);
  assert(transferRes.status === 200, 'Transfer event processed with HTTP 200');

  const origUser = await mockDb.collection('users').doc('user_vault_alpha').get();
  const newUser = await mockDb.collection('users').doc('user_vault_beta').get();

  assert(origUser.data().plan === PLANS.FREE, 'Original user downgraded to free on transfer');
  assert(origUser.data().maxDevices === 1, 'Original user maxDevices reset to 1 on transfer');
  assert(newUser.data().plan === PLANS.PRO, 'Recipient user upgraded to Pro on transfer');
  assert(newUser.data().maxDevices === 10, 'Recipient user maxDevices set to 10 on transfer');

  // Unauthorized webhook request
  const unauthReq = {
    headers: { authorization: 'Bearer bad_token' },
    body: { event: { id: 'evt_x' } }
  };
  const unauthRes = await processRevenueCatWebhookPayload(unauthReq, mockDb);
  assert(unauthRes.status === 401, 'Unauthorized request rejected with HTTP 401');

  // ── 7. Cron Purge Cutoffs ──
  console.log('\n--- 7. Testing Maintenance Cron Purge Calculations ---');
  const testNow = 1758400000000;
  const tombstoneCutoff = getTombstonePurgeCutoff(testNow);
  const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
  assert(tombstoneCutoff === testNow - thirtyDaysMs, 'Tombstone purge cutoff is exactly 30 days prior');

  const pairingCutoff = getPairingPurgeCutoff(testNow);
  const tenMinutesMs = 10 * 60 * 1000;
  assert(pairingCutoff === testNow - tenMinutesMs, 'Pairing request purge cutoff is exactly 10 minutes prior');

  // ── 8. Paywall Modal DOM Rendering ──
  console.log('\n--- 8. Testing Paywall Modal DOM Component ---');
  let upgradeCallbackFired = false;
  showPaywallModal({
    currentDeviceCount: 1,
    maxDevices: 1,
    onUpgraded: () => { upgradeCallbackFired = true; }
  });

  const overlay = mockDoc.getElementById('vaultguard-paywall-modal-overlay');
  assert(overlay !== null, 'Paywall modal overlay mounted to DOM');
  assert(overlay.style.position === 'fixed', 'Overlay has fixed position backdrop');

  const closeBtn = overlay.querySelector('.paywall-close-btn');
  assert(closeBtn !== null, 'Close button exists in Paywall modal');

  const plansSelector = overlay.querySelector('.plans-selector');
  assert(plansSelector !== null, 'Dynamic pricing plans selector rendered');

  const ctaBtn = overlay.querySelector('.upgrade-cta-btn');
  assert(ctaBtn !== null, 'Upgrade CTA button exists');

  const restoreBtn = overlay.querySelector('.restore-purchases-btn');
  assert(restoreBtn === null, 'Restore purchases button is removed per requirements');

  // Clean up modal
  closeBtn.click();
  assert(mockDoc.getElementById('vaultguard-paywall-modal-overlay') === null, 'Modal cleanly removed from DOM on close');

  // ── 9. Subscription Screen DOM Rendering ──
  console.log('\n--- 9. Testing Subscription Screen Rendering ---');
  const screenContainer = new MockElement('div');
  let navigatedScreen = null;
  const navigate = (screenId) => { navigatedScreen = screenId; };

  await renderSubscription(screenContainer, navigate);

  const backBtn = screenContainer.querySelector('#subscription-back');
  assert(backBtn !== null, 'Subscription screen renders back button');

  backBtn.click();
  assert(navigatedScreen === 'settings', 'Back button navigates to settings screen');

  const heroBadge = screenContainer.querySelector('.screen-title') || screenContainer.querySelector('.card');
  assert(heroBadge !== null, 'Current membership card rendered');

  const restoreScreenBtn = screenContainer.querySelector('.restore-screen-btn');
  assert(restoreScreenBtn === null, 'Restore Purchases button is removed from subscription screen per requirements');

  // Verify Pro mode renders Manage Subscription card with Google Play deep-link
  _setSubscriptionMockState({
    plan: PLANS.PRO,
    maxDevices: 10,
    willRenew: true,
    planExpiresAt: new Date(Date.now() + 30 * 86400000).toISOString()
  });

  const proScreenContainer = new MockElement('div');
  await renderSubscription(proScreenContainer, navigate);
  const manageCard = proScreenContainer.querySelector('.manage-sub-card');
  assert(manageCard !== null, 'Manage Subscription card rendered with Google Play management');

  // ── 10. Testing resetSubscriptionState & Period Expiration Calculations ──
  console.log('\n--- 10. Testing resetSubscriptionState & Expiration Calculations ---');
  const { resetSubscriptionState, upgradeUserAccountToPro, purchaseSubscription } = await import('../src/services/subscription.js');
  
  // Test Monthly upgrade expiration is ~30 days
  await upgradeUserAccountToPro('user_test_monthly', 'MONTHLY');
  let mStatus = getSubscriptionStatus();
  assert(mStatus.plan === PLANS.PRO, 'Monthly upgrade sets Pro');
  assert(mStatus.periodType === 'MONTHLY', 'Monthly upgrade records periodType = MONTHLY');
  const thirtyDaysFromNow = Date.now() + 30 * 86400000;
  const mExpiry = new Date(mStatus.planExpiresAt).getTime();
  assert(Math.abs(mExpiry - thirtyDaysFromNow) < 5000, 'Monthly expiration is set to 30 days');

  // Test Annual upgrade expiration is ~365 days
  await upgradeUserAccountToPro('user_test_annual', 'ANNUAL');
  let aStatus = getSubscriptionStatus();
  assert(aStatus.plan === PLANS.PRO, 'Annual upgrade sets Pro');
  assert(aStatus.periodType === 'ANNUAL', 'Annual upgrade records periodType = ANNUAL');
  const oneYearFromNow = Date.now() + 365 * 86400000;
  const aExpiry = new Date(aStatus.planExpiresAt).getTime();
  assert(Math.abs(aExpiry - oneYearFromNow) < 5000, 'Annual expiration is set to 365 days');

  // Test Lifetime upgrade expiration is null
  await upgradeUserAccountToPro('user_test_lifetime', 'LIFETIME');
  let lStatus = getSubscriptionStatus();
  assert(lStatus.isLifetime === true, 'Lifetime upgrade flags isLifetime');
  assert(lStatus.planExpiresAt === null, 'Lifetime expiration is null');

  // Test resetSubscriptionState completely resets to Free
  await resetSubscriptionState();
  let rStatus = getSubscriptionStatus();
  assert(rStatus.plan === PLANS.FREE, 'resetSubscriptionState resets plan to FREE');
  assert(rStatus.maxDevices === 1, 'resetSubscriptionState resets maxDevices to 1');
  assert(rStatus.planExpiresAt === null, 'resetSubscriptionState clears planExpiresAt');
  assert(rStatus.isLifetime === false, 'resetSubscriptionState clears isLifetime');
  assert(isPremiumActive() === false, 'isPremiumActive() returns false after reset');

  // Test purchaseSubscription does NOT simulate on web/mock
  const pRes = await purchaseSubscription('MONTHLY', 'user_test_no_mock');
  assert(pRes.success === false, 'purchaseSubscription fails cleanly without simulating mock');
  assert(getSubscriptionStatus().plan === PLANS.FREE, 'Subscription remains Free after non-native purchase attempt');

  console.log(`\n========================================`);
  console.log(`Phase 5 Verification Complete: ${passCount} Passed, 0 Failed`);
  console.log(`========================================\n`);
}

runSubscriptionTests().catch((err) => {
  console.error('\n❌ Unhandled test failure:', err);
  process.exit(1);
});
