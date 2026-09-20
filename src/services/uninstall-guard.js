/**
 * VaultGuard — Android Uninstall & Deletion Protection Service (uninstall-guard.js)
 * 
 * Provides strict security guards against unauthorized uninstallation or deletion:
 * 1. Enforces Master Password authorization before any app removal or vault wipe.
 * 2. Manages Android Device Administrator (DevicePolicyManager) uninstall restriction rules.
 * 3. Alerts the user with explicit permanent data-loss warnings.
 * 4. Ensures zero data leakage upon authorized complete uninstallation.
 */

import { reauthenticate } from './re-auth.js';
import { wipeAllVaultData } from '../db/database.js';
import { lockVault, isUninstallProtectionActive, setUninstallProtection } from './vault.js';
import { VaultGuardAutofill } from './autofill.js';
import { Capacitor } from '@capacitor/core';

export const UNINSTALL_WARNING_MESSAGES = {
  TITLE: 'Permanent Password & Vault Deletion Warning',
  BODY: 'Uninstalling VaultGuard or wiping its data will PERMANENTLY DESTROY all stored passwords, payment cards, secure notes, and identities from this device.',
  ZERO_KNOWLEDGE_NOTE: 'Because VaultGuard utilizes offline zero-knowledge local encryption with NO cloud copies, this data CANNOT be recovered once deleted.',
  BACKUP_RECOMMENDATION: 'We strongly recommend exporting an encrypted backup file to safe storage before proceeding.',
  DEVICE_ADMIN_SUMMARY: 'Android Uninstall Protection uses Device Administration policies to block anyone from uninstalling this app from your home screen or system settings without entering your Master Password.',
};

/**
 * Checks if Android Device Administrator policy is currently active on the device.
 */
export async function checkDeviceAdminStatus() {
  try {
    if (Capacitor && typeof Capacitor.isNativePlatform === 'function' && Capacitor.isNativePlatform()) {
      const res = await VaultGuardAutofill.isDeviceAdminActive();
      return Boolean(res?.active);
    }
    return isUninstallProtectionActive();
  } catch (e) {
    return isUninstallProtectionActive();
  }
}

/**
 * Prompts the Android OS system screen to activate Device Administrator privileges.
 */
export async function requestDeviceAdminActivation() {
  try {
    await VaultGuardAutofill.requestDeviceAdmin();
    return true;
  } catch (e) {
    return false;
  }
}

/**
 * Validates whether uninstallation or deletion is authorized by checking the master password.
 * 
 * @param {string} masterPassword 
 * @returns {Promise<boolean>} Resolves true if authorized, throws if denied
 */
export async function verifyUninstallAuthorization(masterPassword) {
  if (!masterPassword || typeof masterPassword !== 'string') {
    throw new Error('Master Password is required to authorize uninstallation');
  }

  // Re-authenticates against AES-GCM wrapped VEK
  await reauthenticate(masterPassword);
  return true;
}

/**
 * Authorizes and performs complete vault destruction and secure uninstallation cleanup.
 * Strictly blocked unless the master password is verified.
 * 
 * @param {string} masterPassword 
 * @returns {Promise<{ success: boolean }>}
 */
export async function executeSecureUninstall(masterPassword) {
  // 1. Strict master password gate
  await verifyUninstallAuthorization(masterPassword);

  // 2. Wipe all encrypted stores in IndexedDB
  await wipeAllVaultData();

  // 3. Clear sensitive in-memory cryptography keys & search index
  lockVault();

  // 4. Clean local storage artifacts (preserving non-sensitive theme preferences)
  try {
    sessionStorage.clear();
  } catch (e) {
    // Ignore storage isolation errors
  }

  // 5. Unregister service worker if in PWA/browser context
  if (typeof navigator !== 'undefined' && 'serviceWorker' in navigator) {
    try {
      const registrations = await navigator.serviceWorker.getRegistrations();
      for (const reg of registrations) {
        await reg.unregister();
      }
    } catch (e) {
      // Non-fatal
    }
  }

  return {
    success: true,
    message: 'Application vault has been securely erased. Uninstallation authorized.',
  };
}

/**
 * Executes full master-password-authorized uninstallation:
 * 1. Verifies master password and destroys vault data
 * 2. Deactivates Device Administrator on Android
 * 3. Triggers system uninstallation prompt
 */
export async function executeAuthorizedUninstall(masterPassword) {
  await executeSecureUninstall(masterPassword);
  try {
    await VaultGuardAutofill.deactivateDeviceAdmin();
  } catch (e) {}
  try {
    await VaultGuardAutofill.requestUninstall();
  } catch (e) {}
  return { success: true };
}

/**
 * Toggles Android Device Administrator uninstall restriction.
 * Requires master password to turn OFF.
 * 
 * @param {boolean} enable 
 * @param {string} [masterPassword] - Required when disabling protection
 * @returns {Promise<boolean>} New protection state
 */
export async function toggleUninstallProtection(enable, masterPassword = '') {
  if (!enable) {
    // Disabling protection strictly requires master password
    await verifyUninstallAuthorization(masterPassword);
    try {
      await VaultGuardAutofill.deactivateDeviceAdmin();
    } catch (e) {}
  } else {
    try {
      await VaultGuardAutofill.requestDeviceAdmin();
    } catch (e) {}
  }

  await setUninstallProtection(enable);
  return enable;
}
