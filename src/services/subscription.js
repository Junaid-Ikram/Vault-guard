/**
 * VaultGuard — Subscription & Entitlement Service (subscription.js)
 *
 * Implements the dual-authority subscription architecture:
 * 1. Client-Side: Optimistic fast response via RevenueCat SDK / local entitlement cache.
 * 2. Server-Side: Source of truth on Firestore `users/{userId}` (plan, maxDevices, planExpiresAt).
 *
 * Tiers:
 * - FREE: 1 device, basic sync, hardware Keystore, zero-knowledge local storage.
 * - PREMIUM / PRO: Up to 10 devices, real-time multi-device sync, deterministic LWW, priority recovery.
 *
 * Offline & Downgrade Safety:
 * - Subscriptions expiring or cancelled NEVER forcibly wipe local vaults.
 * - If downgraded to Free with multiple devices, Device #1 continues syncing while
 *   devices > 1 have sync frozen with a prompt to upgrade or revoke surplus devices.
 */

import { getFirestoreInstance, isFirebaseInitialized } from './firebase-config.js';
import { getCloudUser } from './cloud-auth.js';
import { getVaultMeta } from '../db/database.js';

// Plan Constants
export const PLANS = {
  FREE: 'free',
  PRO: 'premium'
};

export const MAX_DEVICES = {
  [PLANS.FREE]: 1,
  [PLANS.PRO]: 10
};

// Feature Keys for Tier Gating
export const FEATURES = {
  MULTI_DEVICE_SYNC: 'multi_device_sync',
  CUSTOM_CATEGORIES: 'custom_categories',
  REWRAP_ENTRIES: 'rewrap_entries',
  REGENERATE_RECOVERY_KEY: 'regenerate_recovery_key',
  ENCRYPTED_BACKUPS: 'encrypted_backups',
  DEVICE_REVOCATION: 'device_revocation',
  UNINSTALL_PROTECTION: 'uninstall_protection' // Exclusive to Annual!
};

export const PRODUCT_IDS = {
  MONTHLY: 'vaultguard_pro_monthly',
  ANNUAL: 'vaultguard_pro_annual',
  ANNUAL_MONTHLY: 'vaultguard_pro_annual_monthly',
  LIFETIME: 'vaultguard_pro_lifetime'
};

export const ENTITLEMENT_ID = 'pro';

/**
 * Safely attempts to dynamically import the RevenueCat Capacitor plugin.
 * Returns { Purchases } if available, or null if the module cannot be resolved
 * (web/dev environments where the native plugin is not installed).
 * @returns {Promise<{ Purchases: any } | null>}
 */
async function safeImportRevenueCat() {
  try {
    return await import('@revenuecat/purchases-capacitor');
  } catch (e) {
    console.warn('[Subscription] RevenueCat module not available:', e.message);
    return null;
  }
}

const SUBSCRIPTION_STORAGE_KEY = 'vaultguard_subscription_status';

/**
 * Safely resolves the RevenueCat Public SDK API key from environment variables.
 * In production builds, this reads import.meta.env.VITE_REVENUECAT_API_KEY from .env
 * Prevents hardcoded API credentials in source control.
 * @returns {string}
 */
export function getRevenueCatApiKey() {
  if (typeof import.meta !== 'undefined' && import.meta.env?.VITE_REVENUECAT_API_KEY) {
    return import.meta.env.VITE_REVENUECAT_API_KEY.trim();
  }
  if (typeof window !== 'undefined' && window.__VAULTGUARD_REVENUECAT_KEY__) {
    return window.__VAULTGUARD_REVENUECAT_KEY__.trim();
  }
  return '';
}

/**
 * Returns true if the current RevenueCat API key is a sandbox/test key (starts with "test_").
 * In production builds, this should NEVER be true. The app will warn users and
 * block purchases when a test key is detected in production environments.
 * @returns {boolean}
 */
export function isTestStoreKey() {
  const key = getRevenueCatApiKey();
  return key.startsWith('test_');
}

function loadCachedSubscription() {
  try {
    if (typeof localStorage !== 'undefined') {
      const raw = localStorage.getItem(SUBSCRIPTION_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && (parsed.plan === PLANS.PRO || parsed.plan === PLANS.FREE)) {
          return parsed;
        }
      }
    }
  } catch (e) {}
  return null;
}

function persistCachedSubscription(state) {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(SUBSCRIPTION_STORAGE_KEY, JSON.stringify(state));
    }
  } catch (e) {}
}

// In-memory / cached entitlement state
let localSubscriptionCache = loadCachedSubscription() || {
  plan: PLANS.FREE,
  maxDevices: MAX_DEVICES[PLANS.FREE],
  planExpiresAt: null,
  isLifetime: false,
  inGracePeriod: false,
  gracePeriodEndsAt: null,
  isCancelled: false,
  willRenew: false,
  periodType: null,
  isTrial: false,
  trialEndDate: null,
  originalPurchaseDate: null,
  lastCheckedAt: 0
};

const listeners = new Set();

/**
 * Notify all registered subscription listeners of a state change
 */
function notifyListeners() {
  const current = getSubscriptionStatus();
  listeners.forEach((callback) => {
    try {
      callback(current);
    } catch (err) {
      console.error('[Subscription] Listener notification error:', err);
    }
  });
}

/**
 * Subscribe to subscription status changes
 * @param {Function} callback
 * @returns {Function} unsubscribe
 */
export function onSubscriptionChange(callback) {
  listeners.add(callback);
  callback(getSubscriptionStatus());
  return () => listeners.delete(callback);
}

/**
 * Initialize RevenueCat Purchases SDK or local mock
 * @param {string} [userId]
 */
export async function initPurchases(userId) {
  try {
    const user = userId || getCloudUser()?.uid;
    
    // Check if Capacitor RevenueCat plugin is available on native platform
    if (typeof window !== 'undefined' && window.Capacitor && window.Capacitor.isPluginAvailable('Purchases')) {
      const apiKey = getRevenueCatApiKey();
      if (!apiKey) {
        console.warn('[Subscription] RevenueCat API key not configured in environment. Running in offline/cached mode.');
        await refreshSubscriptionStatus(user);
        return;
      }

      // Warn in console if test key is being used in production
      if (isTestStoreKey()) {
        console.warn('[Subscription] ⚠️ TEST STORE KEY DETECTED — purchases will use the sandbox store. Do NOT ship with test_ keys in production.');
      }

      const rcModule = await safeImportRevenueCat();
      if (!rcModule) {
        console.warn('[Subscription] RevenueCat module unavailable. Running in offline/cached mode.');
        await refreshSubscriptionStatus(user);
        return;
      }
      const { Purchases } = rcModule;
      await Purchases.configure({
        apiKey,
        appUserID: user || null
      });

      // Listen for customer info updates
      Purchases.addCustomerInfoUpdateListener((customerInfo) => {
        applyRevenueCatCustomerInfo(customerInfo);
      });

      const customerInfo = await Purchases.getCustomerInfo();
      applyRevenueCatCustomerInfo(customerInfo);
    } else {
      // In Web / Node / Testing environment: load from Firestore or local storage cache
      await refreshSubscriptionStatus(user);
    }
  } catch (err) {
    console.warn('[Subscription] RevenueCat SDK initialization fallback:', err.message);
    await refreshSubscriptionStatus();
  }
}

/**
 * Parse and apply RevenueCat CustomerInfo object
 * @param {object} customerInfo
 */
export function applyRevenueCatCustomerInfo(customerInfo) {
  if (!customerInfo || !customerInfo.entitlements) return;

  const proEntitlement = customerInfo.entitlements.active?.[ENTITLEMENT_ID]
    || customerInfo.entitlements.active?.['vaultguard_password_manager_pro']
    || customerInfo.entitlements.active?.['VaultGuard- Password Manager Pro']
    || customerInfo.entitlements.active?.['premium']
    || Object.values(customerInfo.entitlements.active || {})[0];

  if (proEntitlement) {
    const isLifetime = proEntitlement.productIdentifier === PRODUCT_IDS.LIFETIME
      || proEntitlement.periodType === 'lifetime'
      || proEntitlement.periodType === 'LIFETIME'
      || !proEntitlement.expirationDate;

    let periodType = 'ANNUAL';
    if (isLifetime) {
      periodType = 'LIFETIME';
    } else if (
      proEntitlement.productIdentifier?.toLowerCase().includes('month') ||
      proEntitlement.periodType?.toLowerCase()?.includes('month')
    ) {
      periodType = 'MONTHLY';
    } else if (
      proEntitlement.productIdentifier?.toLowerCase().includes('annual') ||
      proEntitlement.productIdentifier?.toLowerCase().includes('year') ||
      proEntitlement.periodType?.toLowerCase()?.includes('annual')
    ) {
      periodType = 'ANNUAL';
    }

    const willRenew = proEntitlement.willRenew !== false && proEntitlement.unsubscribeDetectedAt == null;

    // Detect trial period
    const isTrial = proEntitlement.periodType === 'TRIAL'
      || proEntitlement.periodType === 'trial'
      || proEntitlement.periodType?.toLowerCase() === 'intro';

    localSubscriptionCache = {
      plan: PLANS.PRO,
      maxDevices: MAX_DEVICES[PLANS.PRO],
      planExpiresAt: isLifetime ? null : (proEntitlement.expirationDate || null),
      isLifetime: !!isLifetime,
      inGracePeriod: false,
      gracePeriodEndsAt: null,
      isCancelled: !willRenew,
      willRenew,
      periodType: isTrial ? periodType : periodType,
      isTrial: !!isTrial,
      trialEndDate: isTrial ? (proEntitlement.expirationDate || null) : null,
      originalPurchaseDate: proEntitlement.originalPurchaseDate || customerInfo.originalPurchaseDate || null,
      lastCheckedAt: Date.now()
    };
  } else {
    // Check if user is in grace period or free
    localSubscriptionCache = {
      plan: PLANS.FREE,
      maxDevices: MAX_DEVICES[PLANS.FREE],
      planExpiresAt: null,
      isLifetime: false,
      inGracePeriod: false,
      gracePeriodEndsAt: null,
      isCancelled: false,
      willRenew: false,
      periodType: null,
      isTrial: false,
      trialEndDate: null,
      originalPurchaseDate: null,
      lastCheckedAt: Date.now()
    };
  }

  persistCachedSubscription(localSubscriptionCache);
  notifyListeners();
}

/**
 * Get the current local subscription state
 */
export function getSubscriptionStatus() {
  // Check if expiration has passed
  if (localSubscriptionCache.plan === PLANS.PRO && !localSubscriptionCache.isLifetime) {
    if (localSubscriptionCache.planExpiresAt) {
      const expiry = new Date(localSubscriptionCache.planExpiresAt).getTime();
      if (!isNaN(expiry) && Date.now() > expiry) {
        if (!localSubscriptionCache.inGracePeriod) {
          // Expired -> revert to Free
          localSubscriptionCache.plan = PLANS.FREE;
          localSubscriptionCache.maxDevices = MAX_DEVICES[PLANS.FREE];
          localSubscriptionCache.willRenew = false;
          localSubscriptionCache.periodType = null;
          localSubscriptionCache.isTrial = false;
          localSubscriptionCache.trialEndDate = null;
          persistCachedSubscription(localSubscriptionCache);
        }
      }
    }
  }

  return { ...localSubscriptionCache };
}

/**
 * Check if the active plan is Pro / Premium
 */
export function isPremiumActive() {
  const status = getSubscriptionStatus();
  return status.plan === PLANS.PRO;
}

/**
 * Check if the user is on an Annual (or Lifetime) subscription
 * @returns {boolean}
 */
export function isAnnualActive() {
  const status = getSubscriptionStatus();
  if (status.plan !== PLANS.PRO) return false;
  return status.periodType === 'ANNUAL' || status.periodType === 'LIFETIME' || status.isLifetime === true;
}

/**
 * Check if the active user subscription permits a specific feature.
 * - Free: 1 device, basic local vault.
 * - Pro Monthly: Up to 10 devices, custom categories, rewrap, recovery regen, backups, device revocation.
 * - Pro Annual: Everything in Monthly + Master Password Uninstall Protection (Device Administrator).
 *
 * @param {string} feature - One of FEATURES.*
 * @returns {boolean}
 */
export function canAccessFeature(feature) {
  const status = getSubscriptionStatus();
  const isPro = status.plan === PLANS.PRO;
  const isAnnual = isPro && (status.periodType === 'ANNUAL' || status.periodType === 'LIFETIME' || status.isLifetime === true);

  switch (feature) {
    case FEATURES.UNINSTALL_PROTECTION:
      // Strictly exclusive to Annual subscription
      return isAnnual;

    case FEATURES.MULTI_DEVICE_SYNC:
    case FEATURES.CUSTOM_CATEGORIES:
    case FEATURES.REWRAP_ENTRIES:
    case FEATURES.REGENERATE_RECOVERY_KEY:
    case FEATURES.ENCRYPTED_BACKUPS:
    case FEATURES.DEVICE_REVOCATION:
      // Available to Pro (both Monthly and Annual)
      return isPro;

    default:
      return true;
  }
}

/**
 * Returns user-facing info on why a feature is restricted and what tier is required.
 * @param {string} feature
 * @returns {{ allowed: boolean, requiredPlan: string, featureTitle: string, reason: string }}
 */
export function getFeatureGateInfo(feature) {
  const allowed = canAccessFeature(feature);

  if (feature === FEATURES.UNINSTALL_PROTECTION) {
    return {
      allowed,
      requiredPlan: 'ANNUAL',
      featureTitle: 'Master Password Uninstall Protection',
      reason: 'Master Password Uninstall Protection (Android Device Administrator) is exclusive to the VaultGuard Pro Annual plan.'
    };
  }

  const titles = {
    [FEATURES.MULTI_DEVICE_SYNC]: 'Multi-Device Cloud Sync',
    [FEATURES.CUSTOM_CATEGORIES]: 'Custom Categories',
    [FEATURES.REWRAP_ENTRIES]: 'Repair & Re-wrap Vault Entries',
    [FEATURES.REGENERATE_RECOVERY_KEY]: 'Regenerate Emergency Recovery Key',
    [FEATURES.ENCRYPTED_BACKUPS]: 'Encrypted AEAD Backup Portability',
    [FEATURES.DEVICE_REVOCATION]: 'Instant Hardware Device Revocation'
  };

  return {
    allowed,
    requiredPlan: 'PRO',
    featureTitle: titles[feature] || 'Pro Feature',
    reason: `${titles[feature] || 'This feature'} is included in VaultGuard Pro.`
  };
}

/**
 * Fetch RevenueCat offerings and return dynamic pricing data.
 * Returns an array of available packages with store-supplied prices.
 * Falls back to null if RevenueCat is unavailable (web/dev/offline).
 * @returns {Promise<{ packages: Array, current: object } | null>}
 */
export async function fetchOfferings() {
  try {
    if (typeof window === 'undefined' || !window.Capacitor || !window.Capacitor.isPluginAvailable('Purchases')) {
      return null;
    }

    const rcModule = await safeImportRevenueCat();
    if (!rcModule) return null;

    const { Purchases } = rcModule;
    const offerings = await Purchases.getOfferings();

    if (!offerings?.current) return null;

    const packages = (offerings.current.availablePackages || []).map(pkg => ({
      identifier: pkg.identifier,
      packageType: pkg.packageType,
      productId: pkg.product?.identifier || '',
      priceString: pkg.product?.priceString || '',
      price: pkg.product?.price ?? 0,
      currencyCode: pkg.product?.currencyCode || '',
      title: pkg.product?.title || '',
      description: pkg.product?.description || '',
      introPrice: pkg.product?.introPrice || null,
      // RevenueCat Capacitor plugin provides subscriptionPeriod
      subscriptionPeriod: pkg.product?.subscriptionPeriod || null,
      _raw: pkg
    }));

    return { packages, current: offerings.current };
  } catch (err) {
    console.warn('[Subscription] fetchOfferings error:', err.message);
    return null;
  }
}

/**
 * Returns a deep link URL for the user to manage/cancel their subscription
 * on Google Play Store. On iOS, this would link to App Store subscriptions.
 * @returns {string}
 */
export function getManageSubscriptionUrl() {
  // Google Play subscription management
  return 'https://play.google.com/store/account/subscriptions';
}

/**
 * Refresh subscription status from Firestore user document and live RevenueCat store status
 * @param {string} [userId]
 */
export async function refreshSubscriptionStatus(userId) {
  try {
    const uid = userId || getCloudUser()?.uid;
    const currentStatus = getSubscriptionStatus();

    // 1. On native device, check live store status from RevenueCat first
    if (typeof window !== 'undefined' && window.Capacitor && window.Capacitor.isPluginAvailable('Purchases')) {
      try {
        const rcModule = await safeImportRevenueCat();
        if (rcModule?.Purchases) {
          const customerInfo = await rcModule.Purchases.getCustomerInfo();
          if (customerInfo) {
            applyRevenueCatCustomerInfo(customerInfo);
            const liveState = getSubscriptionStatus();
            if (uid && liveState.plan === PLANS.PRO) {
              await upgradeUserAccountToPro(uid, liveState.periodType || 'ANNUAL', {
                planExpiresAt: liveState.planExpiresAt,
                isLifetime: liveState.isLifetime,
                willRenew: liveState.willRenew,
                periodType: liveState.periodType,
                isTrial: liveState.isTrial,
                trialEndDate: liveState.trialEndDate,
                originalPurchaseDate: liveState.originalPurchaseDate
              }).catch(() => {});
            }
          }
        }
      } catch (rcErr) {
        console.warn('[Subscription] RevenueCat customerInfo refresh error:', rcErr.message);
      }
    }

    if (!uid) return getSubscriptionStatus();

    const firestore = getFirestoreInstance();
    if (!firestore || !isFirebaseInitialized()) return getSubscriptionStatus();

    const { doc, getDoc } = await import('firebase/firestore');
    const userRef = doc(firestore, 'users', uid);
    const userSnap = await getDoc(userRef);

    if (userSnap.exists()) {
      const data = userSnap.data() || {};
      const isCloudPro = data.plan === PLANS.PRO || data.plan === 'pro' || data.plan === 'premium' || (typeof data.maxDevices === 'number' && data.maxDevices > 1);

      // Cloud document is the authority. Do not auto-heal/promote from local cache!
      const plan = isCloudPro ? PLANS.PRO : PLANS.FREE;
      const isLifetime = !!data.isLifetime;
      let planExpiresAt = data.planExpiresAt || null;
      let inGracePeriod = !!data.inGracePeriod;
      let gracePeriodEndsAt = data.gracePeriodEndsAt || null;
      const willRenew = data.willRenew !== false && !data.subscriptionCancelledAt;
      const periodType = data.periodType || (isLifetime ? 'LIFETIME' : 'ANNUAL');

      // Check if plan expired
      if (plan === PLANS.PRO && !isLifetime && planExpiresAt) {
        const expiry = new Date(planExpiresAt).getTime();
        if (!isNaN(expiry) && Date.now() > expiry) {
          if (inGracePeriod && gracePeriodEndsAt) {
            const graceExpiry = new Date(gracePeriodEndsAt).getTime();
            if (Date.now() > graceExpiry) {
              inGracePeriod = false;
            }
          }
        }
      }

      const activePlan = (plan === PLANS.PRO && (!planExpiresAt || isLifetime || new Date(planExpiresAt).getTime() > Date.now() || inGracePeriod))
        ? PLANS.PRO
        : PLANS.FREE;

      localSubscriptionCache = {
        plan: activePlan,
        maxDevices: activePlan === PLANS.PRO ? MAX_DEVICES[PLANS.PRO] : MAX_DEVICES[PLANS.FREE],
        planExpiresAt: activePlan === PLANS.PRO ? planExpiresAt : null,
        isLifetime: activePlan === PLANS.PRO ? isLifetime : false,
        inGracePeriod: activePlan === PLANS.PRO ? inGracePeriod : false,
        gracePeriodEndsAt: activePlan === PLANS.PRO ? gracePeriodEndsAt : null,
        isCancelled: !willRenew,
        willRenew,
        periodType: activePlan === PLANS.PRO ? periodType : null,
        isTrial: !!data.isTrial,
        trialEndDate: data.trialEndDate || null,
        originalPurchaseDate: data.originalPurchaseDate || null,
        lastCheckedAt: Date.now()
      };

      persistCachedSubscription(localSubscriptionCache);
      notifyListeners();
    }
  } catch (err) {
    console.warn('[Subscription] Error refreshing from Firestore:', err.message);
  }

  return getSubscriptionStatus();
}

/**
 * Determine if an additional device can be paired/enrolled
 * @param {number} currentDeviceCount
 * @param {object} [userDoc]
 * @returns {boolean}
 */
export function canAddDevice(currentDeviceCount, userDoc = null) {
  const max = userDoc?.maxDevices || localSubscriptionCache.maxDevices || MAX_DEVICES[PLANS.FREE];
  return currentDeviceCount < max;
}

/**
 * Enforce device limit against Firestore active devices count
 * @param {string} vaultId
 * @param {string} [userId]
 * @returns {Promise<{ allowed: boolean, currentCount: number, maxAllowed: number, plan: string }>}
 */
export async function checkDeviceEnrollmentLimit(vaultId, userId = null) {
  const uid = userId || getCloudUser()?.uid;
  const status = getSubscriptionStatus();

  if (!uid || !vaultId) {
    return {
      allowed: true,
      currentCount: 1,
      maxAllowed: status.maxDevices,
      plan: status.plan
    };
  }

  try {
    const firestore = getFirestoreInstance();
    if (!firestore || !isFirebaseInitialized()) {
      return {
        allowed: status.plan === PLANS.PRO,
        currentCount: 1,
        maxAllowed: status.maxDevices,
        plan: status.plan
      };
    }

    const { doc, getDoc, collection, query, where, getDocs } = await import('firebase/firestore');

    // 1. Direct check of /users/{uid} document
    try {
      const userRef = doc(firestore, 'users', uid);
      const userSnap = await getDoc(userRef);
      if (userSnap.exists()) {
        const userData = userSnap.data() || {};
        const isUserPro = userData.plan === 'premium' || userData.plan === 'pro' || status.plan === PLANS.PRO;
        const maxDev = isUserPro ? MAX_DEVICES[PLANS.PRO] : MAX_DEVICES[PLANS.FREE];
        const devCount = typeof userData.deviceCount === 'number' ? userData.deviceCount : 0;

        if (!isUserPro && devCount >= maxDev) {
          return {
            allowed: false,
            currentCount: devCount,
            maxAllowed: maxDev,
            plan: 'free'
          };
        }
      }
    } catch (uErr) {
      console.warn('[Subscription] User doc check note:', uErr.message);
    }

    // 2. Query devices subcollection for verified count
    const devicesRef = collection(firestore, 'vaults', vaultId, 'devices');
    const q = query(devicesRef, where('userId', '==', uid), where('isRevoked', '==', false));
    const snap = await getDocs(q);

    const activeCount = snap.size;
    const allowed = status.plan === PLANS.PRO || activeCount < status.maxDevices;

    return {
      allowed,
      currentCount: activeCount,
      maxAllowed: status.maxDevices,
      plan: status.plan
    };
  } catch (err) {
    console.warn('[Subscription] Error checking device count:', err.message);
    return {
      allowed: status.plan === PLANS.PRO,
      currentCount: 1,
      maxAllowed: status.maxDevices,
      plan: status.plan
    };
  }
}

/**
 * Determine if a specific device is authorized to sync given its enrollment index
 * If user downgrades to Free, Device #1 syncs, while extra devices are paused.
 * @param {number} deviceIndex (0-based index of device enrollment)
 * @param {number} [maxDevices]
 * @returns {boolean}
 */
export function isSyncPermittedForDeviceIndex(deviceIndex, maxDevices = null) {
  const limit = maxDevices != null ? maxDevices : localSubscriptionCache.maxDevices;
  return deviceIndex < limit;
}

/**
 * Directly upgrades the user account to Pro/Premium both locally and in Firestore.
 * Updates /users/{userId} and /vaults/{vaultId} so that Firestore security rules
 * and other enrolled devices immediately recognize the Pro capacity.
 * 
 * @param {string} [userId]
 * @param {string} [packageType='ANNUAL']
 * @returns {Promise<{ success: boolean }>}
 */
export async function upgradeUserAccountToPro(userId = null, packageType = 'ANNUAL', details = {}) {
  let uid = userId || getCloudUser()?.uid;
  if (!uid) {
    try {
      const { getFirebaseAuth } = await import('./firebase-config.js');
      const auth = getFirebaseAuth();
      uid = auth?.currentUser?.uid || null;
    } catch (e) {}
  }

  const normPackageType = (packageType || 'ANNUAL').toUpperCase();
  const isLifetime = normPackageType === 'LIFETIME' || details.isLifetime === true;

  let planExpiresAt = null;
  let periodType = normPackageType;
  let willRenew = details.willRenew !== false;

  if (isLifetime) {
    planExpiresAt = null;
    periodType = 'LIFETIME';
    willRenew = false;
  } else if (details.planExpiresAt) {
    planExpiresAt = details.planExpiresAt;
    periodType = details.periodType || normPackageType;
  } else if (normPackageType === 'MONTHLY' || normPackageType.includes('MONTH')) {
    // 30 days from now
    planExpiresAt = new Date(Date.now() + 30 * 86400000).toISOString();
    periodType = 'MONTHLY';
  } else {
    // Annual: 365 days from now
    planExpiresAt = new Date(Date.now() + 365 * 86400000).toISOString();
    periodType = 'ANNUAL';
  }

  localSubscriptionCache = {
    plan: PLANS.PRO,
    maxDevices: MAX_DEVICES[PLANS.PRO],
    planExpiresAt,
    isLifetime,
    inGracePeriod: false,
    gracePeriodEndsAt: null,
    isCancelled: !willRenew,
    willRenew,
    periodType,
    isTrial: !!details.isTrial,
    trialEndDate: details.trialEndDate || null,
    originalPurchaseDate: details.originalPurchaseDate || null,
    lastCheckedAt: Date.now()
  };
  persistCachedSubscription(localSubscriptionCache);
  notifyListeners();

  if (uid) {
    try {
      const firestore = getFirestoreInstance();
      if (firestore && isFirebaseInitialized()) {
        const { doc, getDoc, setDoc } = await import('firebase/firestore');
        const userRef = doc(firestore, 'users', uid);
        await setDoc(userRef, {
          plan: 'premium',
          maxDevices: MAX_DEVICES[PLANS.PRO],
          isLifetime,
          planExpiresAt,
          periodType,
          willRenew,
          isTrial: !!details.isTrial,
          trialEndDate: details.trialEndDate || null,
          originalPurchaseDate: details.originalPurchaseDate || null,
          updatedAt: new Date().toISOString()
        }, { merge: true });

        const vaultMeta = await getVaultMeta();
        let targetVaultId = vaultMeta?.vaultId;
        if (!targetVaultId) {
          try {
            const userSnap = await getDoc(userRef);
            targetVaultId = userSnap.data()?.vaultId;
          } catch (e) {}
        }
        if (targetVaultId) {
          const vaultRef = doc(firestore, 'vaults', targetVaultId);
          await setDoc(vaultRef, {
            maxDevices: MAX_DEVICES[PLANS.PRO],
            updatedAt: new Date().toISOString()
          }, { merge: true }).catch(() => {});
        }
      }
    } catch (err) {
      console.warn('[Subscription] Failed to persist Pro plan to Firestore:', err.message);
    }
  }

  return { success: true };
}

/**
 * Purchase a subscription package via RevenueCat native SDK.
 * Disallows simulated mocks so only authentic Google Play/Store purchases grant Pro.
 * @param {string} packageType ('MONTHLY' | 'ANNUAL' | 'LIFETIME')
 * @param {string} [userId]
 * @returns {Promise<{ success: boolean, customerInfo?: object, error?: string, userCancelled?: boolean }>}
 */
export async function purchaseSubscription(packageType, userId = null) {
  try {
    const productId = PRODUCT_IDS[packageType] || packageType;

    if (typeof window !== 'undefined' && window.Capacitor && window.Capacitor.isPluginAvailable('Purchases')) {
      const rcModule = await safeImportRevenueCat();
      if (!rcModule) {
        return {
          success: false,
          error: 'RevenueCat in-app purchase module is not initialized on this device.'
        };
      }
      const { Purchases } = rcModule;

      // Identify customer in RevenueCat using Firebase UID
      const uid = userId || getCloudUser()?.uid;
      if (uid) {
        try {
          await Purchases.logIn({ appUserID: uid });
        } catch (loginErr) {
          console.warn('[Subscription] RevenueCat logIn note:', loginErr.message);
        }
      }

      const offerings = await Purchases.getOfferings();
      const isPackageMatch = (p) => {
        if (!p) return false;
        const pId = p.product?.identifier || '';
        const pType = (p.packageType || p.identifier || '').toUpperCase();
        if (pId === productId || pId.startsWith(productId + ':') || pId === (packageType === 'ANNUAL' ? 'vaultguard_pro_annual:annual' : 'vaultguard_pro_monthly:monthly')) return true;
        if (pType === packageType.toUpperCase()) return true;
        if (packageType === 'MONTHLY' && (pType === 'MONTHLY' || pType === '$RC_MONTHLY' || pId.toLowerCase().includes('month'))) return true;
        if (packageType === 'ANNUAL' && (pType === 'ANNUAL' || pType === '$RC_ANNUAL' || pId.toLowerCase().includes('annual') || pId.toLowerCase().includes('year'))) return true;
        return false;
      };

      let packageToBuy = null;
      if (offerings.current && offerings.current.availablePackages) {
        packageToBuy = offerings.current.availablePackages.find(isPackageMatch);
      }
      if (!packageToBuy && offerings.all) {
        for (const offering of Object.values(offerings.all)) {
          const match = offering.availablePackages?.find(isPackageMatch);
          if (match) {
            packageToBuy = match;
            break;
          }
        }
      }

      let customerInfo = null;

      if (packageToBuy) {
        const purchaseResult = await Purchases.purchasePackage({ aPackage: packageToBuy });
        customerInfo = purchaseResult?.customerInfo;
      } else {
        // Fallback direct product purchase (tries both standard and colon-suffixed base plan IDs)
        try {
          const purchaseResult = await Purchases.purchaseStoreProduct({ product: { identifier: productId } });
          customerInfo = purchaseResult?.customerInfo;
        } catch (fbErr) {
          const colonId = packageType === 'ANNUAL' ? 'vaultguard_pro_annual:annual' : 'vaultguard_pro_monthly:monthly';
          const purchaseResult = await Purchases.purchaseStoreProduct({ product: { identifier: colonId } });
          customerInfo = purchaseResult?.customerInfo;
        }
      }

      if (!customerInfo) {
        return { success: false, error: 'Purchase could not be verified. Please check your payment method and try again.' };
      }

      applyRevenueCatCustomerInfo(customerInfo);
      const current = getSubscriptionStatus();

      if (current.plan === PLANS.PRO) {
        await upgradeUserAccountToPro(userId, packageType, {
          planExpiresAt: current.planExpiresAt,
          isLifetime: current.isLifetime,
          willRenew: current.willRenew,
          periodType: current.periodType || packageType,
          isTrial: current.isTrial,
          trialEndDate: current.trialEndDate,
          originalPurchaseDate: current.originalPurchaseDate
        }).catch((e) => console.warn('[Subscription] Firestore Pro sync warning:', e.message));

        return { success: true, customerInfo };
      } else {
        return {
          success: false,
          error: 'Payment is being processed. Your Pro entitlement may take a moment to activate. Please wait and reopen the app.'
        };
      }
    } else {
      // In web/browser environments, return clear error without granting Pro
      return {
        success: false,
        error: 'Google Play in-app subscriptions can only be purchased from the installed native Android application.'
      };
    }
  } catch (err) {
    console.error('[Subscription] Purchase error:', err);
    if (
      err.userCancelled ||
      err.code === '1' ||
      err.code === 1 ||
      (err.message && err.message.toLowerCase().includes('cancel'))
    ) {
      return { success: false, userCancelled: true, error: 'Purchase was cancelled.' };
    }
    // Handle pending purchases (waiting for parental approval etc.)
    if (err.code === '10' || err.message?.toLowerCase().includes('pending')) {
      return {
        success: false,
        error: 'Your purchase is pending approval. Once approved, Pro will activate automatically.'
      };
    }
    return { success: false, error: err.message || 'Purchase was cancelled or failed.' };
  }
}

/**
 * Restore previous purchases
 * @param {string} [userId]
 * @returns {Promise<{ success: boolean, restored: boolean, error?: string }>}
 */
export async function restorePurchases(userId = null) {
  try {
    if (typeof window !== 'undefined' && window.Capacitor && window.Capacitor.isPluginAvailable('Purchases')) {
      const rcModule = await safeImportRevenueCat();
      if (!rcModule) {
        await refreshSubscriptionStatus();
        const isPro = isPremiumActive();
        return { success: true, restored: isPro };
      }
      const { Purchases } = rcModule;
      const uid = userId || getCloudUser()?.uid;
      if (uid) {
        try {
          await Purchases.logIn({ appUserID: uid });
        } catch (_) {}
      }
      const { customerInfo } = await Purchases.restorePurchases();
      applyRevenueCatCustomerInfo(customerInfo);
      const isPro = isPremiumActive();
      if (isPro) {
        const current = getSubscriptionStatus();
        await upgradeUserAccountToPro(uid, current.periodType || 'ANNUAL', {
          planExpiresAt: current.planExpiresAt,
          isLifetime: current.isLifetime,
          willRenew: current.willRenew,
          periodType: current.periodType,
          isTrial: current.isTrial,
          trialEndDate: current.trialEndDate,
          originalPurchaseDate: current.originalPurchaseDate
        }).catch(() => {});
      }
      return { success: true, restored: isPro };
    } else {
      await refreshSubscriptionStatus();
      const isPro = isPremiumActive();
      return { success: true, restored: isPro };
    }
  } catch (err) {
    console.error('[Subscription] Restore error:', err);
    return { success: false, restored: false, error: err.message || 'Restore failed' };
  }
}

/**
 * Completely resets in-memory and local storage subscription status back to Free tier,
 * and disconnects any bound RevenueCat customer session.
 * Used during account deletion and fresh signup to guarantee no subscription inheritance.
 * @returns {Promise<void>}
 */
export async function resetSubscriptionState() {
  localSubscriptionCache = {
    plan: PLANS.FREE,
    maxDevices: MAX_DEVICES[PLANS.FREE],
    planExpiresAt: null,
    isLifetime: false,
    inGracePeriod: false,
    gracePeriodEndsAt: null,
    isCancelled: false,
    willRenew: false,
    periodType: null,
    isTrial: false,
    trialEndDate: null,
    originalPurchaseDate: null,
    lastCheckedAt: Date.now()
  };

  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem(SUBSCRIPTION_STORAGE_KEY);
    }
  } catch (e) {}

  // Log out of RevenueCat if running on native device
  try {
    if (typeof window !== 'undefined' && window.Capacitor && window.Capacitor.isPluginAvailable('Purchases')) {
      const rcModule = await safeImportRevenueCat();
      if (rcModule?.Purchases) {
        await rcModule.Purchases.logOut().catch(() => {});
      }
    }
  } catch (e) {}

  notifyListeners();
}

/**
 * For testing and mock verification
 * @param {object} customState
 */
export function _setSubscriptionMockState(customState) {
  localSubscriptionCache = {
    ...localSubscriptionCache,
    ...customState
  };
  persistCachedSubscription(localSubscriptionCache);
  notifyListeners();
}
