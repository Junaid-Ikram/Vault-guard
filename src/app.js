/**
 * VaultGuard — App Shell, State Router & Orchestrator (app.js)
 */

import { isVaultCreated, isVaultUnlocked, subscribeVaultState, getVaultSettings } from './services/vault.js';
import { initAuthGuard } from './services/auth-guard.js';
import { createNavBar } from './components/nav-bar.js';

import { renderOnboarding } from './screens/onboarding.js';
import { renderLockScreen } from './screens/lock-screen.js';
import { renderDashboard } from './screens/dashboard.js';
import { renderVaultList } from './screens/vault-list.js';
import { renderEntryDetail } from './screens/entry-detail.js';
import { renderGenerator } from './screens/generator.js';
import { renderSettings } from './screens/settings.js';
import { renderCloudSettings } from './screens/cloud-settings.js';
import { renderDeviceManagement } from './screens/device-management.js';
import { renderSubscription } from './screens/subscription.js';
import { initPurchases } from './services/subscription.js';
import { dismissSplashScreen } from './components/splash-screen.js';
import { startRemoteSyncListener, stopRemoteSyncListener, syncNow, initAutoSyncLifecycle, pullAllRemoteEntries } from './services/sync-engine.js';
import { showDeviceApprovalModal } from './components/device-approval-modal.js';
import { ensureCloudVaultAndDeviceProvisioned } from './services/device-trust.js';
import { getFirebaseDb } from './services/firebase-config.js';
import { isCloudSignedIn, waitForCloudAuthReady } from './services/cloud-auth.js';
import { getVaultMeta } from './db/database.js';
import { getDeviceId, initDeviceIdentity } from './crypto/device-identity.js';
import { collection, onSnapshot } from 'firebase/firestore';

let currentScreenId = 'dashboard';
let currentScreenParams = {};
let appRootEl = null;
let lastKnownUnlockedState = null;
let pairingUnsubscribe = null;

const MAIN_TAB_SCREENS = new Set(['dashboard', 'vault-list', 'generator', 'settings']);

/**
 * Initializes the VaultGuard application.
 * @param {HTMLElement} rootElement 
 */
export async function initApp(rootElement) {
  const splashStartTime = Date.now();
  appRootEl = rootElement;

  // 0. Initialize Hardware Device Identity (Android persistent ID), Cloud Auth readiness & Purchases SDK
  await Promise.all([
    initDeviceIdentity().catch(() => {}),
    waitForCloudAuthReady().catch(() => {}),
    initPurchases().catch(() => {}),
  ]);

  // 1. Initialize Inactivity & Auto-lock Auth Guard
  initAuthGuard();

  // 2. Initialize Automatic Background Sync Lifecycle
  initAutoSyncLifecycle();

  // 3. Load and apply initial theme
  const settings = await getVaultSettings();
  let activeTheme = settings?.theme;
  if (!activeTheme) {
    try {
      activeTheme = localStorage.getItem('vaultguard_theme');
    } catch (e) {}
  }
  if (!activeTheme) {
    const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    activeTheme = prefersDark ? 'dark' : 'light';
  }
  document.documentElement.setAttribute('data-theme', activeTheme);
  try {
    localStorage.setItem('vaultguard_theme', activeTheme);
    const themeMeta = document.querySelector('meta[name="theme-color"]');
    if (themeMeta) {
      const isLight = activeTheme === 'light' || activeTheme === 'rose';
      themeMeta.setAttribute('content', isLight ? '#f8fafc' : '#06060f');
    }
  } catch (e) {}

  // 4. Subscribe to vault state changes (lock / unlock)
  subscribeVaultState(({ isUnlocked: unlocked }) => {
    if (lastKnownUnlockedState === unlocked) return;
    lastKnownUnlockedState = unlocked;

    if (!unlocked) {
      // Stop remote sync listeners on lock
      stopRemoteSyncListener();
      if (pairingUnsubscribe) {
        try { pairingUnsubscribe(); } catch (e) {}
        pairingUnsubscribe = null;
      }

      // Vault was locked -> go to lock screen unless already onboarding
      if (currentScreenId !== 'onboarding') {
        navigate('lock');
      }
    } else {
      // Start background sync listener, queue drain, and pairing listener when unlocked ONLY if vault is cloud-linked
      waitForCloudAuthReady().then(async () => {
        const meta = await getVaultMeta();
        if (meta?.cloudLinked && isCloudSignedIn()) {
          ensureCloudVaultAndDeviceProvisioned()
            .then(async () => {
              await pullAllRemoteEntries().catch(() => {});
              try {
                const { healAndVerifyAllEntries, getActiveVEK } = await import('./services/vault.js');
                const activeVek = getActiveVEK();
                if (activeVek) await healAndVerifyAllEntries(activeVek).catch(() => {});
              } catch (e) {}
              syncNow().catch(() => {});
              startPairingRequestListener().catch(() => {});
            })
            .catch(async () => {
              await pullAllRemoteEntries().catch(() => {});
              try {
                const { healAndVerifyAllEntries, getActiveVEK } = await import('./services/vault.js');
                const activeVek = getActiveVEK();
                if (activeVek) await healAndVerifyAllEntries(activeVek).catch(() => {});
              } catch (e) {}
              syncNow().catch(() => {});
              startPairingRequestListener().catch(() => {});
            });
        }
      });

      // Vault was unlocked from lock screen
      if (currentScreenId === 'lock') {
        navigate('dashboard');
      }
    }
  });

  // 4. Initial Navigation Check
  const created = await isVaultCreated();
  if (!created) {
    await navigate('onboarding');
  } else if (!isVaultUnlocked()) {
    await navigate('lock');
  } else {
    await navigate('dashboard');
  }

  // 5. Dismiss animated splash screen after minimum display time
  const elapsed = Date.now() - splashStartTime;
  const minDisplayTime = 2600; // 2.6s provides full visibility of the encryption cycle
  const delay = Math.max(0, minDisplayTime - elapsed);

  setTimeout(() => {
    dismissSplashScreen();
  }, delay);
}

/**
 * Navigates to a target screen.
 * 
 * @param {string} screenId 
 * @param {object} [params={}] 
 */
export async function navigate(screenId, params = {}) {
  currentScreenId = screenId;
  currentScreenParams = params;
  await routeCurrentScreen();
}

/**
 * Routes and renders the active screen.
 */
async function routeCurrentScreen() {
  if (!appRootEl) return;

  const created = await isVaultCreated();
  const unlocked = isVaultUnlocked();

  // Route security enforcement
  if (!created) {
    if (currentScreenId !== 'onboarding') {
      currentScreenId = 'onboarding';
    }
  } else if (!unlocked) {
    if (currentScreenId !== 'lock' && currentScreenId !== 'onboarding') {
      currentScreenId = 'lock';
    }
  }

  appRootEl.innerHTML = '';

  const screenContainer = document.createElement('div');
  screenContainer.id = 'screen-outlet';
  screenContainer.style.flex = '1';
  screenContainer.style.display = 'flex';
  screenContainer.style.flexDirection = 'column';
  appRootEl.appendChild(screenContainer);

  // Render active screen
  switch (currentScreenId) {
    case 'onboarding':
      renderOnboarding(screenContainer, navigate);
      break;

    case 'lock':
      renderLockScreen(screenContainer, navigate);
      break;

    case 'dashboard':
      await renderDashboard(screenContainer, navigate);
      break;

    case 'vault-list':
      await renderVaultList(screenContainer, navigate, currentScreenParams);
      break;

    case 'entry-detail':
      await renderEntryDetail(screenContainer, navigate, currentScreenParams);
      break;

    case 'generator':
      renderGenerator(screenContainer, navigate, currentScreenParams);
      break;

    case 'settings':
      await renderSettings(screenContainer, navigate);
      break;

    case 'cloud-settings':
      await renderCloudSettings(screenContainer, navigate);
      break;

    case 'device-management':
      await renderDeviceManagement(screenContainer, navigate);
      break;

    case 'subscription':
      await renderSubscription(screenContainer, navigate);
      break;

    default:
      await renderDashboard(screenContainer, navigate);
      break;
  }

  // Render bottom navigation bar on main tabs when unlocked
  if (unlocked && MAIN_TAB_SCREENS.has(currentScreenId)) {
    const navBar = createNavBar(currentScreenId, (tabId) => {
      navigate(tabId);
    });
    appRootEl.appendChild(navBar);
  }
}

async function startPairingRequestListener() {
  if (pairingUnsubscribe) return;
  const db = getFirebaseDb();
  if (!db) return;

  const meta = await getVaultMeta();
  const vaultId = meta?.vaultId;
  if (!vaultId) return;

  const thisDeviceId = await getDeviceId();
  const pendingColRef = collection(db, 'vaults', vaultId, 'pendingDevices');

  pairingUnsubscribe = onSnapshot(pendingColRef, (snapshot) => {
    for (const change of snapshot.docChanges()) {
      if (change.type === 'added' || change.type === 'modified') {
        const req = change.doc.data();
        if (req && req.status === 'pending' && req.deviceId !== thisDeviceId) {
          if (Date.now() <= new Date(req.expiresAt).getTime()) {
            showDeviceApprovalModal(req).catch(() => {});
          }
        }
      }
    }
  }, () => {});
}

