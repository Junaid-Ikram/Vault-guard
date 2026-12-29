/**
 * VaultGuard — Firebase Initialization & App Check Service (firebase-config.js)
 * 
 * Provides modular Firebase v10+ initialization:
 * - Firebase Authentication (email/password)
 * - Cloud Firestore (encrypted sync collections)
 * - Firebase App Check with Play Integrity (Android) and Debug/reCAPTCHA (Web)
 * - Safe offline resilience: Vault remains 100% operational even if Firebase is unconfigured or unreachable.
 */

import { initializeApp, getApps, getApp } from 'firebase/app';
import { getAuth } from 'firebase/auth';
import { getFirestore, enableIndexedDbPersistence } from 'firebase/firestore';
import { initializeAppCheck, CustomProvider, ReCaptchaV3Provider } from 'firebase/app-check';
import { Capacitor } from '@capacitor/core';

const FIREBASE_CONFIG_STORAGE_KEY = 'vaultguard_firebase_config';

let activeConfig = null;
let firebaseApp = null;
let firebaseAuth = null;
let firestoreDb = null;
let firebaseAppCheck = null;

/**
 * Returns default or stored Firebase configuration.
 * @returns {object|null}
 */
export function getSavedFirebaseConfig() {
  if (activeConfig) {
    return activeConfig;
  }

  if (typeof localStorage !== 'undefined') {
    try {
      const saved = localStorage.getItem(FIREBASE_CONFIG_STORAGE_KEY);
      if (saved) {
        return JSON.parse(saved);
      }
    } catch (e) {}
  }

  // Check window global injection (e.g. environment config)
  if (typeof window !== 'undefined' && window.__VAULTGUARD_FIREBASE_CONFIG__) {
    return window.__VAULTGUARD_FIREBASE_CONFIG__;
  }

  // Check Vite environment variables (e.g. .env or build-time env)
  try {
    if (typeof import.meta !== 'undefined' && import.meta.env) {
      if (import.meta.env.VITE_FIREBASE_CONFIG) {
        try {
          const parsed = JSON.parse(import.meta.env.VITE_FIREBASE_CONFIG);
          if (parsed && parsed.apiKey && parsed.projectId) {
            return parsed;
          }
        } catch (e) {}
      }

      const apiKey = import.meta.env.VITE_FIREBASE_API_KEY;
      const projectId = import.meta.env.VITE_FIREBASE_PROJECT_ID;
      if (apiKey && projectId) {
        return {
          apiKey,
          authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN || `${projectId}.firebaseapp.com`,
          projectId,
          storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET || `${projectId}.appspot.com`,
          messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID || '',
          appId: import.meta.env.VITE_FIREBASE_APP_ID || '',
        };
      }
    }
  } catch (e) {}

  return null;
}

/**
 * Saves and updates the Firebase configuration.
 * @param {object} config 
 */
export function saveFirebaseConfig(config) {
  if (!config || !config.apiKey || !config.projectId) {
    throw new Error('Invalid Firebase config: apiKey and projectId are required');
  }

  activeConfig = config;

  if (typeof localStorage !== 'undefined') {
    try {
      localStorage.setItem(FIREBASE_CONFIG_STORAGE_KEY, JSON.stringify(config));
    } catch (e) {}
  }

  // Reset instances so next access reinitializes
  firebaseApp = null;
  firebaseAuth = null;
  firestoreDb = null;
  firebaseAppCheck = null;

  initFirebase(config);
}

/**
 * Clears stored and in-memory Firebase configuration.
 */
export function clearFirebaseConfig() {
  activeConfig = null;
  if (typeof localStorage !== 'undefined') {
    try {
      localStorage.removeItem(FIREBASE_CONFIG_STORAGE_KEY);
    } catch (e) {}
  }
  firebaseApp = null;
  firebaseAuth = null;
  firestoreDb = null;
  firebaseAppCheck = null;
}

/**
 * Checks if Firebase credentials have been configured.
 * @returns {boolean}
 */
export function isFirebaseConfigured() {
  const config = getSavedFirebaseConfig();
  return Boolean(config && config.apiKey && config.projectId);
}

/**
 * Initializes the Firebase application, Auth, and Firestore instances.
 * @param {object} [customConfig]
 * @returns {{ app: object|null, auth: object|null, db: object|null }}
 */
export function initFirebase(customConfig = null) {
  const config = customConfig || getSavedFirebaseConfig();
  if (!config || !config.apiKey || !config.projectId) {
    return { app: null, auth: null, db: null };
  }

  try {
    const existingApps = getApps();
    if (existingApps.length > 0) {
      firebaseApp = existingApps[0];
    } else {
      firebaseApp = initializeApp(config);
    }

    firebaseAuth = getAuth(firebaseApp);
    firestoreDb = getFirestore(firebaseApp);

    // Initialize App Check defense layer
    initAppCheck(firebaseApp, config.appCheckDebugToken);

    return {
      app: firebaseApp,
      auth: firebaseAuth,
      db: firestoreDb,
    };
  } catch (err) {
    console.warn('Firebase initialization warning:', err.message);
    return { app: null, auth: null, db: null };
  }
}

/**
 * Initializes Firebase App Check with Play Integrity on Android or Debug Provider in development.
 * 
 * @param {object} app - FirebaseApp instance
 * @param {string} [debugToken] - Optional debug token for local testing
 */
export function initAppCheck(app, debugToken = null) {
  if (!app || firebaseAppCheck) return firebaseAppCheck;

  try {
    if (debugToken) {
      if (typeof window !== 'undefined') {
        window.FIREBASE_APPCHECK_DEBUG_TOKEN = debugToken;
      }
      firebaseAppCheck = initializeAppCheck(app, {
        provider: new CustomProvider({
          getToken: async () => ({
            token: debugToken,
            expireTimeMillis: Date.now() + 3600000,
          }),
        }),
        isTokenAutoRefreshEnabled: true,
      });
      return firebaseAppCheck;
    }

    const recaptchaSiteKey = (typeof import.meta !== 'undefined' && import.meta.env?.VITE_FIREBASE_RECAPTCHA_SITE_KEY)
      ? import.meta.env.VITE_FIREBASE_RECAPTCHA_SITE_KEY.trim()
      : '';
    const isNative = typeof Capacitor !== 'undefined' && Capacitor.isNativePlatform && Capacitor.isNativePlatform();

    if (!isNative && recaptchaSiteKey) {
      firebaseAppCheck = initializeAppCheck(app, {
        provider: new ReCaptchaV3Provider(recaptchaSiteKey),
        isTokenAutoRefreshEnabled: true,
      });
    }
  } catch (e) {
    // App Check failure should never crash local vault functionality
    console.warn('App Check initialization note:', e.message);
  }

  return firebaseAppCheck;
}

/**
 * Gets the active FirebaseAuth instance, initializing if necessary.
 * @returns {object|null}
 */
export function getFirebaseAuth() {
  if (!firebaseAuth) {
    initFirebase();
  }
  return firebaseAuth;
}

/**
 * Gets the active Firestore instance, initializing if necessary.
 * @returns {object|null}
 */
export function getFirebaseDb() {
  if (!firestoreDb) {
    initFirebase();
  }
  return firestoreDb;
}

/**
 * Gets the active FirebaseApp instance.
 * @returns {object|null}
 */
export function getFirebaseApp() {
  if (!firebaseApp) {
    initFirebase();
  }
  return firebaseApp;
}

export const getFirestoreInstance = getFirebaseDb;
export const isFirebaseInitialized = isFirebaseConfigured;
