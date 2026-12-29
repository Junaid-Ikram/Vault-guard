/**
 * VaultGuard — OS-Integrated Clipboard Service (clipboard.js)
 * 
 * Implements secure clipboard copying with automated clearing:
 * 1. Android Native Integration: Marks text as EXTRA_IS_SENSITIVE (API 33+) to prevent
 *    clipboard history retention on keyboards (Samsung Keyboard, Gboard) and hide preview UI.
 * 2. Dynamic Timer Configuration: Adheres to the user's default setting in Settings (10s, 30s, 60s, or 0/never).
 * 3. Automatic Foreground & Background Clearing: Clears without user action when the timer expires,
 *    and guarantees clearance when returning to the app if timer elapsed in the background.
 * 4. Zero-Friction Web Fallback: Avoids navigator.clipboard.readText() which causes DOMException
 *    without direct user gesture in timer callbacks.
 */

import { Capacitor } from '@capacitor/core';
import { VaultGuardAutofill } from './autofill.js';
import { getVaultSettings, subscribeVaultState } from './vault.js';

let activeClearTimer = null;
let clearExpiryTime = 0;
let isInternalCopy = false;

/**
 * Synchronizes the auto-clear timer duration to the native Android autofill plugin.
 * @param {number} seconds 
 */
export async function syncClipboardSettings(seconds) {
  if (Capacitor.isNativePlatform()) {
    try {
      await VaultGuardAutofill.setDefaultClearTimer({ seconds: seconds || 30 });
    } catch (e) {}
  }
}

// Initial settings synchronization with native OS
getVaultSettings().then((s) => {
  if (s && typeof s.clipboardClearSeconds === 'number') {
    syncClipboardSettings(s.clipboardClearSeconds);
  }
}).catch(() => {});

// Listen for vault lock to cancel/clear clipboard immediately
try {
  subscribeVaultState((state) => {
    if (!state.isUnlocked) {
      cancelClipboardTimer();
    }
  });
} catch (e) {}

// Listen for native Android clipboard cleared events
if (Capacitor.isNativePlatform()) {
  try {
    VaultGuardAutofill.addListener('clipboardCleared', () => {
      dispatchClipboardEvent('cleared');
    });
  } catch (e) {
    // Listener setup fallback
  }
}

// Lifecycle and manual copy listeners
if (typeof document !== 'undefined') {
  // 1. If timer expired while app was hidden/minimized, clear immediately upon returning
  document.addEventListener('visibilitychange', async () => {
    if (document.visibilityState === 'visible' && clearExpiryTime > 0 && Date.now() >= clearExpiryTime) {
      clearExpiryTime = 0;
      await attemptClearClipboard();
    }
  });
  window.addEventListener('focus', async () => {
    if (clearExpiryTime > 0 && Date.now() >= clearExpiryTime) {
      clearExpiryTime = 0;
      await attemptClearClipboard();
    }
  });

  // 2. Universal Manual Copy Interceptor: catches manual text selection copying inside the app
  document.addEventListener('copy', async () => {
    if (isInternalCopy) return; // Managed by copySensitiveText

    try {
      const settings = await getVaultSettings().catch(() => null);
      const clearSeconds = typeof settings?.clipboardClearSeconds === 'number' && settings.clipboardClearSeconds > 0
        ? settings.clipboardClearSeconds
        : 30;

      // Ensure timer is registered in web layer
      if (activeClearTimer) {
        clearTimeout(activeClearTimer);
      }
      clearExpiryTime = Date.now() + (clearSeconds * 1000);
      activeClearTimer = setTimeout(async () => {
        await attemptClearClipboard();
      }, clearSeconds * 1000);

      // On native platform, update the native timer
      if (Capacitor.isNativePlatform()) {
        await VaultGuardAutofill.setDefaultClearTimer({ seconds: clearSeconds }).catch(() => {});
      }
    } catch (err) {
      console.warn('Manual copy clear scheduling failed:', err);
    }
  });
}

/**
 * Copies sensitive text to the clipboard and starts an auto-clear countdown timer.
 * 
 * @param {string} text - Secret text to copy
 * @param {number|null} [explicitSeconds=null] - Optional override seconds. If null, uses user setting.
 * @returns {Promise<{ success: boolean, clearSeconds: number }>}
 */
export async function copySensitiveText(text, explicitSeconds = null) {
  if (!text) return { success: false, clearSeconds: 0 };

  let clearAfterSeconds = explicitSeconds;
  if (clearAfterSeconds === null || clearAfterSeconds === undefined) {
    try {
      const settings = await getVaultSettings();
      clearAfterSeconds = typeof settings?.clipboardClearSeconds === 'number'
        ? settings.clipboardClearSeconds
        : 30;
    } catch (e) {
      clearAfterSeconds = 30;
    }
  }

  // If unset or negative, enforce default 30s auto-clear
  if (clearAfterSeconds === null || clearAfterSeconds === undefined || clearAfterSeconds < 0) {
    clearAfterSeconds = 30;
  }

  isInternalCopy = true;
  try {
    // Clear any previous scheduled web timer
    if (activeClearTimer) {
      clearTimeout(activeClearTimer);
      activeClearTimer = null;
    }
    clearExpiryTime = 0;

    // 1. Android Native Execution (sets EXTRA_IS_SENSITIVE and schedules OS handler)
    if (Capacitor.isNativePlatform()) {
      try {
        await VaultGuardAutofill.copyToClipboard({
          text,
          clearAfterSeconds,
        });
      } catch (nativeErr) {
        console.warn('Native clipboard copy error:', nativeErr);
      }
    } else {
      // 2. Web Clipboard API / Fallback execution (Only run in browser)
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        } else {
          const textarea = document.createElement('textarea');
          textarea.value = text;
          textarea.style.position = 'fixed';
          textarea.style.opacity = '0';
          document.body.appendChild(textarea);
          textarea.focus();
          textarea.select();
          document.execCommand('copy');
          document.body.removeChild(textarea);
        }
      } catch (webErr) {
        console.warn('Web clipboard writeText error:', webErr);
      }
    }

    // 3. Schedule web auto-clear countdown if enabled
    if (clearAfterSeconds > 0) {
      clearExpiryTime = Date.now() + (clearAfterSeconds * 1000);
      activeClearTimer = setTimeout(async () => {
        await attemptClearClipboard();
      }, clearAfterSeconds * 1000);
    }

    return { success: true, clearSeconds: clearAfterSeconds };
  } catch (err) {
    console.error('Failed to copy sensitive text:', err);
    return { success: false, clearSeconds: 0 };
  } finally {
    setTimeout(() => {
      isInternalCopy = false;
    }, 500);
  }
}

/**
 * Attempts to clear clipboard both on native Android and Web layers.
 */
async function attemptClearClipboard() {
  try {
    // Native Android clear
    if (Capacitor.isNativePlatform()) {
      try {
        await VaultGuardAutofill.clearClipboard();
      } catch (e) {}
    } else {
      // Web clear (direct write without readText gesture dependency; only for browser)
      if (navigator.clipboard && navigator.clipboard.writeText) {
        try {
          await navigator.clipboard.writeText('');
        } catch (e) {
          // Document may be unfocused
        }
      }
    }

    dispatchClipboardEvent('cleared');
  } catch (err) {
    // Silently handle
  } finally {
    activeClearTimer = null;
    clearExpiryTime = 0;
  }
}

/**
 * Immediately clears the clipboard and cancels any scheduled timers.
 */
export async function clearClipboardNow() {
  cancelClipboardTimer();
  await attemptClearClipboard();
}

/**
 * Clears any active clipboard timers immediately (e.g. on vault lock).
 */
export function cancelClipboardTimer() {
  if (activeClearTimer) {
    clearTimeout(activeClearTimer);
    activeClearTimer = null;
  }
  clearExpiryTime = 0;
}

function dispatchClipboardEvent(type) {
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('vaultguard:clipboard', { detail: { type } }));
  }
}
