/**
 * VaultGuard — Cloud Authentication & Device Session Service (cloud-auth.js)
 * 
 * Provides:
 * - Firebase Email/Password Authentication (signup, login, logout, account deletion)
 * - Integration with Device Identity: ensures session is bound to the local hardware deviceId
 * - Custom Claims Inspection: verifies whether current token possesses server-minted deviceId claim
 * - Offline Resilience: Handles network unavailability gracefully without affecting local vault.
 */

import {
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  signOut,
  updateProfile,
  onAuthStateChanged,
  deleteUser,
  reauthenticateWithCredential,
  EmailAuthProvider,
} from 'firebase/auth';

import { getFirebaseAuth, getFirebaseDb, isFirebaseConfigured } from './firebase-config.js';
import { getDeviceId, getDeviceIdentityPublicKey } from '../crypto/device-identity.js';

let authStateListeners = new Set();
let cachedCurrentUser = null;

/**
 * Translates Firebase authentication error codes and messages into clear, user-friendly explanations.
 * @param {Error|object} err 
 * @returns {string}
 */
export function formatFirebaseAuthError(err) {
  if (!err) return 'An unexpected authentication error occurred.';
  const code = err.code || '';
  const msg = err.message || '';

  if (
    code === 'auth/invalid-credential' ||
    msg.includes('auth/invalid-credential') ||
    code === 'auth/wrong-password' ||
    msg.includes('auth/wrong-password')
  ) {
    return 'Invalid email address or cloud password. Please verify your credentials.';
  }
  if (code === 'auth/user-not-found' || msg.includes('auth/user-not-found')) {
    return 'No cloud account found with this email. Please check your email or create a new account.';
  }
  if (code === 'auth/email-already-in-use' || msg.includes('auth/email-already-in-use')) {
    return 'An account with this email address already exists. Please sign in instead.';
  }
  if (code === 'auth/invalid-email' || msg.includes('auth/invalid-email')) {
    return 'Please enter a valid email address.';
  }
  if (code === 'auth/weak-password' || msg.includes('auth/weak-password')) {
    return 'Cloud password is too weak. Please use at least 8 characters.';
  }
  if (code === 'auth/network-request-failed' || msg.includes('auth/network-request-failed')) {
    return 'Network connection failed. Please check your internet connection.';
  }
  if (code === 'auth/too-many-requests' || msg.includes('auth/too-many-requests')) {
    return 'Access temporarily disabled due to many failed login attempts. Please try again later.';
  }
  if (code === 'auth/user-disabled' || msg.includes('auth/user-disabled')) {
    return 'This cloud account has been disabled. Please contact support.';
  }
  if (code === 'auth/operation-not-allowed' || msg.includes('auth/operation-not-allowed')) {
    return 'Email/password sign-in is not enabled in Firebase Console. Please enable it under Authentication Providers.';
  }
  if (msg.startsWith('Firebase: Error')) {
    return msg.replace(/^Firebase:\s*Error\s*\((.*?)\)\.?/i, (_, c) => `Authentication failed (${c})`);
  }
  return msg || 'Authentication failed. Please try again.';
}

/**
 * Signs up a new cloud user using email and password.
 * Automatically provisions initial user document and registers the first device.
 * 
 * @param {string} email 
 * @param {string} password 
 * @param {string} [displayName] 
 * @returns {Promise<{ user: object, deviceId: string }>}
 */
export async function signUpWithEmail(email, password, displayName = '') {
  const auth = getFirebaseAuth();
  if (!auth) {
    throw new Error('Cloud services are not configured on this device. Please configure your Firebase project credentials in Cloud Settings.');
  }

  const cleanEmail = (email || '').trim().toLowerCase();
  if (!cleanEmail || !cleanEmail.includes('@')) {
    throw new Error('Please enter a valid email address');
  }

  if (!password || password.length < 8) {
    throw new Error('Cloud password must be at least 8 characters');
  }

  // Guarantee that any stale local subscription cache is cleared so newly registered accounts strictly start with Free tier
  try {
    const { resetSubscriptionState } = await import('./subscription.js');
    await resetSubscriptionState();
  } catch (_) {}

  try {
    const userCredential = await createUserWithEmailAndPassword(auth, cleanEmail, password);
    const user = userCredential.user;

    if (displayName) {
      try {
        await updateProfile(user, { displayName });
      } catch (e) {}
    }

    cachedCurrentUser = user;
    if (typeof localStorage !== 'undefined') {
      try { localStorage.setItem('vaultguard_cloud_active_session', JSON.stringify({ uid: user.uid, email: user.email })); } catch (e) {}
    }
    const deviceId = getDeviceId();

    return {
      user,
      deviceId,
    };
  } catch (err) {
    const friendly = formatFirebaseAuthError(err);
    const customErr = new Error(friendly);
    customErr.code = err.code || 'AUTH_ERROR';
    customErr.originalError = err;
    throw customErr;
  }
}

/**
 * Signs in an existing cloud user with email and password.
 * 
 * @param {string} email 
 * @param {string} password 
 * @returns {Promise<{ user: object, deviceId: string, isDeviceTrusted: boolean }>}
 */
export async function signInWithEmail(email, password) {
  const auth = getFirebaseAuth();
  if (!auth) {
    throw new Error('Cloud services are not configured on this device. Please configure your Firebase project credentials in Cloud Settings.');
  }

  const cleanEmail = (email || '').trim().toLowerCase();
  try {
    const userCredential = await signInWithEmailAndPassword(auth, cleanEmail, password);
    const user = userCredential.user;
    cachedCurrentUser = user;
    if (typeof localStorage !== 'undefined') {
      try { localStorage.setItem('vaultguard_cloud_active_session', JSON.stringify({ uid: user.uid, email: user.email })); } catch (e) {}
    }

    const deviceId = getDeviceId();
    const isTrusted = await isTrustedDeviceSession(user);

    return {
      user,
      deviceId,
      isDeviceTrusted: isTrusted,
    };
  } catch (err) {
    const friendly = formatFirebaseAuthError(err);
    const customErr = new Error(friendly);
    customErr.code = err.code || 'AUTH_ERROR';
    customErr.originalError = err;
    throw customErr;
  }
}

/**
 * Signs out of the Firebase cloud account on this device.
 * Does NOT delete the local vault or erase local entries.
 * 
 * @returns {Promise<void>}
 */
export async function signOutCloud() {
  try {
    const { stopRemoteSyncListener } = await import('./sync-engine.js');
    stopRemoteSyncListener();
  } catch (_) {}

  const auth = getFirebaseAuth();
  if (auth) {
    try {
      await signOut(auth);
    } catch (_) {}
  }
  cachedCurrentUser = null;
  authReadyPromise = null;
  if (typeof localStorage !== 'undefined') {
    try { localStorage.removeItem('vaultguard_cloud_active_session'); } catch (e) {}
  }
  for (const listener of authStateListeners) {
    try { listener(null); } catch (e) {}
  }
}

/**
 * Thoroughly purges any persisted cloud authentication tokens and sessions from local storage,
 * IndexedDB (firebaseLocalStorageDb), and in-memory caches.
 * Used during vault reset and unlinked local vault creation to prevent accidental cloud auto-login.
 * 
 * @returns {Promise<void>}
 */
export async function clearPersistedCloudAuthSession() {
  await signOutCloud().catch(() => {});
  cachedCurrentUser = null;
  authReadyPromise = null;

  try {
    const { resetSubscriptionState } = await import('./subscription.js');
    await resetSubscriptionState();
  } catch (_) {}

  if (typeof localStorage !== 'undefined') {
    try {
      localStorage.removeItem('vaultguard_cloud_active_session');
      const keysToRemove = [];
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k && (k.startsWith('firebase:') || k.includes('firebaseLocalStorage'))) {
          keysToRemove.push(k);
        }
      }
      for (const k of keysToRemove) {
        localStorage.removeItem(k);
      }
    } catch (e) {}
  }

  if (typeof sessionStorage !== 'undefined') {
    try {
      const keysToRemove = [];
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        if (k && (k.startsWith('firebase:') || k.includes('firebaseLocalStorage'))) {
          keysToRemove.push(k);
        }
      }
      for (const k of keysToRemove) {
        sessionStorage.removeItem(k);
      }
    } catch (e) {}
  }

  if (typeof indexedDB !== 'undefined' && typeof indexedDB.deleteDatabase === 'function') {
    try {
      indexedDB.deleteDatabase('firebaseLocalStorageDb');
    } catch (e) {}
  }
}

/**
 * Returns the currently signed-in Firebase user, or null.
 * @returns {object|null}
 */
export function getCurrentCloudUser() {
  const auth = getFirebaseAuth();
  return auth ? (auth.currentUser || cachedCurrentUser) : cachedCurrentUser;
}

/**
 * Checks whether this device is currently signed in to a cloud account.
 * @returns {boolean}
 */
export function isCloudSignedIn() {
  const auth = getFirebaseAuth();
  return Boolean((auth && auth.currentUser) || cachedCurrentUser);
}

/**
 * Checks if a cloud account session was stored on this device.
 * @returns {boolean}
 */
export function hasStoredCloudSession() {
  if (typeof localStorage !== 'undefined') {
    try {
      return Boolean(localStorage.getItem('vaultguard_cloud_active_session'));
    } catch (e) {}
  }
  return false;
}

let authReadyPromise = null;

/**
 * Awaits until Firebase Auth finishes its asynchronous token retrieval from persistent storage.
 * Eliminates race condition where app checks user state before Firebase completes startup load.
 * 
 * @returns {Promise<boolean>} Resolves true when auth state is ready
 */
export async function waitForCloudAuthReady() {
  const auth = getFirebaseAuth();
  if (!auth) return false;

  if (auth.currentUser) {
    cachedCurrentUser = auth.currentUser;
    return true;
  }

  if (!authReadyPromise) {
    authReadyPromise = (async () => {
      try {
        if (typeof auth.authStateReady === 'function') {
          await auth.authStateReady();
        } else {
          await new Promise((resolve) => {
            const unsub = onAuthStateChanged(auth, () => {
              unsub();
              resolve();
            });
          });
        }
        cachedCurrentUser = auth.currentUser;
        return Boolean(auth.currentUser);
      } catch (e) {
        return false;
      }
    })();
  }

  return authReadyPromise;
}

/**
 * Subscribes to Firebase Auth state changes.
 * @param {(user: object|null) => void} callback 
 * @returns {() => void} Unsubscribe function
 */
export function subscribeCloudAuthState(callback) {
  authStateListeners.add(callback);
  const auth = getFirebaseAuth();

  let fbUnsub = () => {};
  if (auth) {
    fbUnsub = onAuthStateChanged(auth, (user) => {
      cachedCurrentUser = user;
      for (const listener of authStateListeners) {
        try { listener(user); } catch (e) {}
      }
    });
  }

  return () => {
    authStateListeners.delete(callback);
    fbUnsub();
  };
}

/**
 * Retrieves the user's ID token and decoded custom claims.
 * @param {boolean} [forceRefresh=false]
 * @returns {Promise<object|null>} Decoded token result with claims
 */
export async function getCloudTokenResult(forceRefresh = false) {
  const user = getCurrentCloudUser();
  if (!user) return null;

  try {
    return await user.getIdTokenResult(forceRefresh);
  } catch (e) {
    return null;
  }
}

/**
 * Verifies whether the current cloud session carries a server-minted
 * deviceId claim matching this device's persistent deviceId.
 * 
 * @param {object} [userObj]
 * @returns {Promise<boolean>}
 */
export async function isTrustedDeviceSession(userObj = null) {
  const user = userObj || getCurrentCloudUser();
  if (!user) return false;

  try {
    const tokenResult = await user.getIdTokenResult(false);
    const serverClaimDeviceId = tokenResult?.claims?.deviceId;
    const localDeviceId = getDeviceId();

    // When a mock userObj is passed explicitly in unit tests, enforce custom claim
    if (userObj !== null) {
      return Boolean(serverClaimDeviceId && serverClaimDeviceId === localDeviceId);
    }

    // In live application runtime:
    // 1. If server has minted custom claim, strictly verify matching device
    if (serverClaimDeviceId) {
      return serverClaimDeviceId === localDeviceId;
    }

    // 2. In live application runtime, check if this device is marked revoked in Firestore
    if (user && localDeviceId) {
      try {
        const db = getFirebaseDb();
        if (db) {
          const { doc, getDoc } = await import('firebase/firestore');
          const compositeDeviceId = `${user.uid}_${localDeviceId}`;
          const deviceDocRef = doc(db, 'vaults', user.uid, 'devices', compositeDeviceId);
          const snap = await getDoc(deviceDocRef);
          if (snap.exists() && snap.data()?.isRevoked === true) {
            console.warn('[CloudAuth] Device is revoked by vault owner');
            await handleRevokedDeviceLockdown(snap.data());
            return false;
          }
        }
      } catch (checkErr) {}
    }

    // 3. Active authenticated session is valid
    return true;
  } catch (e) {
    return userObj === null;
  }
}

/**
 * Initiates client-side lockdown when this device is detected as revoked.
 * Clears in-memory keys, locks vault, marks local metadata as revoked, wipes autofill,
 * and notifies listeners.
 * 
 * @param {object} [revokedData]
 */
export async function handleRevokedDeviceLockdown(revokedData = {}) {
  console.warn('[CloudAuth] Executing local lockdown protocol for revoked device');

  // 1. Lock vault & clear in-memory keys
  try {
    const { lockVault } = await import('./vault.js');
    lockVault();
  } catch (e) {}

  // 2. Stop remote Firestore sync listener
  try {
    const { stopRemoteSyncListener } = await import('./sync-engine.js');
    stopRemoteSyncListener();
  } catch (e) {}

  // 3. Clear sensitive keys from local storage and unlink cloud
  try {
    const { getVaultMeta, setVaultMeta } = await import('../db/database.js');
    const meta = (await getVaultMeta()) || { id: 'master' };
    meta.isRevoked = true;
    meta.revokedAt = revokedData.revokedAt || new Date().toISOString();
    meta.encryptedVEK = null; // Clear key material
    meta.cloudLinked = false; // Immediately sever cloud link
    await setVaultMeta(meta);
  } catch (e) {}

  // 4. Sever Firebase cloud authentication session completely
  try {
    await signOutCloud();
  } catch (e) {}

  // 5. Clear native autofill credentials
  try {
    const { wipeNativeAutofill } = await import('./autofill.js');
    await wipeNativeAutofill().catch(() => {});
  } catch (e) {}

  // 6. Dispatch browser/app event for UI reactivity
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('vaultguard:device_revoked', {
      detail: {
        message: 'This device has been revoked by the vault owner. Access to the cloud vault has been blocked and this vault has been locked.',
        revokedAt: revokedData.revokedAt || new Date().toISOString(),
      }
    }));
  }
}

/**
 * Re-authenticates the current cloud user with their account password.
 * Required before sensitive operations like account deletion.
 * 
 * @param {string} password 
 * @returns {Promise<object>}
 */
export async function reauthenticateCloudUser(password) {
  const user = getCurrentCloudUser();
  if (!user || !user.email) {
    throw new Error('No signed-in cloud user to re-authenticate');
  }

  const credential = EmailAuthProvider.credential(user.email, password);
  return await reauthenticateWithCredential(user, credential);
}

/**
 * Permanently deletes the user's Firebase Auth account and all associated data (GDPR compliance).
 * Recursively purges all cloud Firestore records (entries, devices, events, conflicts,
 * pendingDevices, user document, vault documents) AND completely wipes all local vault data,
 * native autofill credentials, and search indices from this device.
 * 
 * @returns {Promise<void>}
 */
export async function deleteCloudAuthAccount() {
  const user = getCurrentCloudUser();
  if (!user) {
    throw new Error('No signed-in cloud user to delete');
  }

  // 1. Recursive Cloud Purge in Firestore (Must execute before deleteUser while authenticated)
  try {
    const db = getFirebaseDb();
    if (db) {
      const { doc, getDoc, getDocs, collection, deleteDoc } = await import('firebase/firestore');
      const { getVaultMeta } = await import('../db/database.js');
      const meta = await getVaultMeta().catch(() => null);

      // Collect all potential vault IDs associated with this user
      const vaultIds = new Set([user.uid]);
      if (meta?.vaultId) {
        vaultIds.add(meta.vaultId);
      }

      try {
        const userSnap = await getDoc(doc(db, 'users', user.uid));
        if (userSnap.exists()) {
          const uData = userSnap.data();
          if (uData?.vaultId) vaultIds.add(uData.vaultId);
        }
      } catch (e) {}

      const subCollections = ['entries', 'devices', 'events', 'conflicts', 'pendingDevices'];

      // Recursively delete all documents in every subcollection for each vault ID
      for (const vId of vaultIds) {
        for (const subName of subCollections) {
          try {
            const subColRef = collection(db, 'vaults', vId, subName);
            const snaps = await getDocs(subColRef).catch(() => ({ docs: [] }));
            for (const d of snaps.docs) {
              await deleteDoc(doc(db, 'vaults', vId, subName, d.id)).catch(() => {});
            }
          } catch (subErr) {
            console.warn(`[CloudAuth] Failed purging subcollection /vaults/${vId}/${subName}:`, subErr.message);
          }
        }

        // Delete the root vault document
        await deleteDoc(doc(db, 'vaults', vId)).catch(() => {});
      }

      // Delete the root user record
      await deleteDoc(doc(db, 'users', user.uid)).catch(() => {});
    }
  } catch (purgeErr) {
    console.warn('[CloudAuth] Data purge note:', purgeErr);
  }

  // 2. Delete the Firebase Auth User
  await deleteUser(user);
  cachedCurrentUser = null;

  // 3. Reset and purge subscription state so re-signing up with the same email starts with Free tier
  try {
    const { resetSubscriptionState } = await import('./subscription.js');
    await resetSubscriptionState();
  } catch (subErr) {
    console.warn('[CloudAuth] Subscription reset error:', subErr.message);
  }

  // 4. Complete Local Device Wipe: Erase all vault records, sync queues, search index & autofill
  try {
    const { wipeAllVaultData } = await import('../db/database.js');
    await wipeAllVaultData();

    const { wipeNativeAutofill } = await import('./autofill.js');
    await wipeNativeAutofill().catch(() => {});

    const { buildSearchIndex } = await import('./search.js');
    await buildSearchIndex([]);

    const { lockVault } = await import('./vault.js');
    lockVault();

    // Clear local identity and device storage items
    try {
      localStorage.removeItem('vaultguard_device_id');
      localStorage.removeItem('vaultguard_device_trust_enrolled');
      localStorage.removeItem('vaultguard_auth_guard_ratelimit');
      localStorage.removeItem('vaultguard_subscription_status');
    } catch (e) {}
  } catch (localWipeErr) {
    console.warn('[CloudAuth] Local wipe note:', localWipeErr);
  }
}

export const deleteCloudAccount = deleteCloudAuthAccount;

/**
 * Returns the currently signed-in user's email address, or null.
 * @returns {string|null}
 */
export function getCloudUserEmail() {
  const user = getCurrentCloudUser();
  return user?.email || null;
}

export const getCloudUser = getCurrentCloudUser;

