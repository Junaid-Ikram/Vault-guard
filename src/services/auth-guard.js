/**
 * VaultGuard — Auth Guard, Inactivity & Tamper-Resistant Rate Limiter (auth-guard.js)
 * 
 * Enterprise-Grade Protection:
 * 1. Authoritative Persistence in IndexedDB (`vault_meta`) with clock-tamper detection.
 * 2. Strict 24-Hour (86,400s) Lockout enforced upon reaching 0 attempts remaining.
 * 3. Monotonic / Clock Rollback Protection preventing time-travel bypass.
 * 4. Safe "Reset Vault & Start Fresh" destructive recovery support.
 */

import { lockVault, isVaultUnlocked, getVaultSettings } from './vault.js';
import { getVaultMeta, setVaultMeta, wipeAllVaultData } from '../db/database.js';

export const LOCKOUT_DURATION_MS = 24 * 60 * 60 * 1000; // 24 Hours = 86,400,000 ms
export const DEFAULT_MAX_ATTEMPTS = 10; // 10 failed attempts before 24-hour lockout

/**
 * Returns the authoritative maximum unlock attempts allowed (minimum 10).
 * Migrates any legacy 5-attempt vaults to 10.
 * @param {object} meta 
 * @returns {number}
 */
export function getAuthoritativeMaxAttempts(meta) {
  const configured = Number(meta?.settings?.maxUnlockAttempts);
  if (configured && configured >= 10) {
    return configured;
  }
  return DEFAULT_MAX_ATTEMPTS; // 10
}

let cachedAutoLockMinutes = 2;
let lastActivityTime = Date.now();
let hiddenSince = null;
let heartbeatInterval = null;
let lastUnlockAttemptTime = 0;

const MIN_ATTEMPT_INTERVAL_MS = 500;

/**
 * Updates the cached auto-lock duration in memory.
 * @param {number} minutes 
 */
export function setCachedAutoLockMinutes(minutes) {
  if (typeof minutes === 'number' && minutes > 0) {
    cachedAutoLockMinutes = minutes;
  }
}

/**
 * Calculates exponential delay in seconds for intermediate failed attempts: min(2^(attempts-1), 60)
 * @param {number} attempts 
 * @returns {number} Seconds to wait
 */
export function calculateExponentialDelaySeconds(attempts) {
  if (attempts <= 1) return 0;
  return Math.min(Math.pow(2, attempts - 1), 60);
}

/**
 * Formats seconds into hh:mm:ss display string (e.g. 23:41:18).
 * @param {number} totalSeconds 
 * @returns {string}
 */
export function formatLockoutDuration(totalSeconds) {
  const s = Math.max(0, Math.floor(totalSeconds));
  const hrs = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  return `${hrs.toString().padStart(2, '0')}:${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
}

/**
 * Checks current authoritative lockout status from persistent database with clock tampering detection.
 * @returns {Promise<{ isLockedOut: boolean, is24HourLockout: boolean, remainingSeconds: number, attempts: number, maxAttempts: number, canResetVault: boolean, isWipeTriggered: boolean }>}
 */
export async function getLockoutStatus() {
  const meta = await getVaultMeta();
  if (!meta) {
    return {
      isLockedOut: false,
      is24HourLockout: false,
      remainingSeconds: 0,
      attempts: 0,
      maxAttempts: DEFAULT_MAX_ATTEMPTS,
      canResetVault: false,
      isWipeTriggered: false,
    };
  }

  const now = Date.now();
  const attempts = meta.failedAttempts || 0;
  const lastFailedAt = meta.lastFailedAt || 0;
  const maxAttempts = getAuthoritativeMaxAttempts(meta);
  if (meta.settings && meta.settings.maxUnlockAttempts !== maxAttempts) {
    meta.settings.maxUnlockAttempts = maxAttempts;
    await setVaultMeta(meta);
  }
  const wipeOnMax = meta.settings?.wipeOnMaxAttempts || false;
  const lastKnownTime = meta.lastKnownTime || 0;

  // 1. Clock Rollback & Tamper Detection
  let effectiveNow = now;
  if (lastKnownTime && now < lastKnownTime) {
    // Clock moved backward! Adjust baseline so lockout cannot be cleared by turning clock back.
    const rollbackShift = lastKnownTime - now;
    if (meta.lockoutUntil) {
      meta.lockoutUntil += rollbackShift;
      await setVaultMeta(meta);
    }
    effectiveNow = lastKnownTime;
  } else {
    // Clock is moving forward normally, update lastKnownTime
    if (now > lastKnownTime) {
      meta.lastKnownTime = now;
      await setVaultMeta(meta);
    }
  }

  // 2. Wipe policy trigger
  if (attempts >= maxAttempts && wipeOnMax) {
    return {
      isLockedOut: true,
      is24HourLockout: true,
      remainingSeconds: 0,
      attempts,
      maxAttempts,
      canResetVault: false,
      isWipeTriggered: true,
    };
  }

  // 3. 24-Hour Authoritative Lockout check
  if (meta.lockoutUntil) {
    if (!meta.migratedTo10Attempts || attempts < maxAttempts) {
      // Clear legacy/premature lockout from old 5-attempt limit and start with 10 attempts
      delete meta.lockoutUntil;
      meta.failedAttempts = 0;
      meta.migratedTo10Attempts = true;
      await setVaultMeta(meta);
      try {
        localStorage.removeItem('vaultguard_lockout_hint');
      } catch (_) {}
    } else if (effectiveNow < meta.lockoutUntil) {
      const remainingSec = Math.ceil((meta.lockoutUntil - effectiveNow) / 1000);
      return {
        isLockedOut: true,
        is24HourLockout: true,
        remainingSeconds: remainingSec,
        attempts,
        maxAttempts,
        canResetVault: false,
        isWipeTriggered: false,
      };
    } else {
      // 24-hour lockout has expired!
      // The user can now either try entering their password again or choose "Reset Vault & Start Fresh"
      return {
        isLockedOut: false,
        is24HourLockout: false,
        remainingSeconds: 0,
        attempts,
        maxAttempts,
        canResetVault: true,
        isWipeTriggered: false,
      };
    }
  }

  // 4. Intermediate Exponential Delay for attempts 2, 3, 4
  const delaySec = calculateExponentialDelaySeconds(attempts);
  if (delaySec > 0) {
    const elapsed = effectiveNow - lastFailedAt;
    const requiredMs = delaySec * 1000;
    if (elapsed < requiredMs) {
      return {
        isLockedOut: true,
        is24HourLockout: false,
        remainingSeconds: Math.ceil((requiredMs - elapsed) / 1000),
        attempts,
        maxAttempts,
        canResetVault: false,
        isWipeTriggered: false,
      };
    }
  }

  return {
    isLockedOut: false,
    is24HourLockout: false,
    remainingSeconds: 0,
    attempts,
    maxAttempts,
    canResetVault: false,
    isWipeTriggered: false,
  };
}

/**
 * Records a failed unlock attempt.
 * Enforces 24-hour lockout when attempts reach maxAttempts (0 remaining).
 * @returns {Promise<{ delaySeconds: number, attempts: number, isLockedOut24h: boolean, isWiped: boolean }>}
 */
export async function recordFailedAttempt() {
  const meta = await getVaultMeta();
  if (!meta) return { delaySeconds: 0, attempts: 0, isLockedOut24h: false, isWiped: false };

  const now = Date.now();
  const attempts = (meta.failedAttempts || 0) + 1;
  meta.failedAttempts = attempts;
  meta.lastFailedAt = now;
  meta.lastKnownTime = Math.max(now, meta.lastKnownTime || 0);

  const maxAttempts = getAuthoritativeMaxAttempts(meta);
  const wipeOnMax = meta.settings?.wipeOnMaxAttempts || false;

  // If user opted into immediate wipe on max attempts
  if (attempts >= maxAttempts && wipeOnMax) {
    await wipeAllVaultData();
    localStorage.removeItem('vaultguard_lockout_hint');
    return { delaySeconds: 0, attempts, isLockedOut24h: true, isWiped: true };
  }

  // When failed attempts reach maxAttempts -> Enter real 24-hour lockout
  if (attempts >= maxAttempts) {
    const lockoutUntil = now + LOCKOUT_DURATION_MS;
    meta.lockoutUntil = lockoutUntil;
    await setVaultMeta(meta);

    // Non-authoritative hint for instant UI render
    try {
      localStorage.setItem('vaultguard_lockout_hint', JSON.stringify({
        lockoutUntil,
        attempts,
      }));
    } catch (_) {}

    return {
      delaySeconds: Math.floor(LOCKOUT_DURATION_MS / 1000),
      attempts,
      isLockedOut24h: true,
      isWiped: false,
    };
  }

  // Intermediate failed attempt -> Exponential backoff
  await setVaultMeta(meta);
  const delaySeconds = calculateExponentialDelaySeconds(attempts);

  return {
    delaySeconds,
    attempts,
    isLockedOut24h: false,
    isWiped: false,
  };
}

/**
 * Resets failed attempt counter and clears lockout upon successful master password authentication.
 */
export async function resetFailedAttempts() {
  const meta = await getVaultMeta();
  if (!meta) return;

  meta.failedAttempts = 0;
  delete meta.lockoutUntil;
  meta.lastFailedAt = 0;
  meta.lastKnownTime = Date.now();
  await setVaultMeta(meta);

  try {
    localStorage.removeItem('vaultguard_lockout_hint');
  } catch (_) {}
}

/**
 * Performs complete destructive reset of all local vault data, keys, and native AutoFill storage.
 */
export async function executeDestructiveVaultReset() {
  // 1. Sever any active Firebase cloud authentication session & stop sync
  try {
    const { clearPersistedCloudAuthSession } = await import('./cloud-auth.js');
    await clearPersistedCloudAuthSession().catch(() => {});
  } catch (_) {}

  try {
    const { stopRemoteSyncListener } = await import('./sync-engine.js');
    stopRemoteSyncListener();
  } catch (_) {}

  // 2. Lock memory state and clear in-memory search index
  try {
    const { lockVault } = await import('./vault.js');
    lockVault();
  } catch (_) {}

  try {
    const { destroySearchIndex } = await import('./search.js');
    destroySearchIndex();
  } catch (_) {}

  // 3. Rotate device identity to ensure a fresh, unrevoked hardware ID
  try {
    const { rotateDeviceId } = await import('../crypto/device-identity.js');
    rotateDeviceId();
  } catch (_) {}

  // 4. Wipe local IndexedDB database (only deletes local data; never deletes cloud entries)
  await wipeAllVaultData();

  // 5. Clear localStorage hints
  try {
    localStorage.removeItem('vaultguard_lockout_hint');
    localStorage.removeItem('vaultguard_tos_agreed');
    localStorage.removeItem('vaultguard_tos_date');
  } catch (_) {}

  // 6. Clear native Android AutoFill database via plugin if available
  try {
    const { Plugins } = window.Capacitor || {};
    if (Plugins?.VaultGuardAutofill?.wipeAutofillData) {
      await Plugins.VaultGuardAutofill.wipeAutofillData();
    }
  } catch (_) {}
}

/**
 * Enforces minimum interval between rapid unlock submissions.
 * @returns {boolean} True if allowed to proceed
 */
export function checkRateLimit() {
  const now = Date.now();
  if (now - lastUnlockAttemptTime < MIN_ATTEMPT_INTERVAL_MS) {
    return false;
  }
  lastUnlockAttemptTime = now;
  return true;
}

/**
 * Refreshes user activity timestamp. Throttled to avoid unnecessary writes.
 */
function recordActivity() {
  lastActivityTime = Date.now();
}

/**
 * Starts the inactivity and visibility monitoring system.
 */
export function initAuthGuard() {
  getVaultSettings().then((settings) => {
    if (settings?.autoLockMinutes) {
      cachedAutoLockMinutes = settings.autoLockMinutes;
    }
  }).catch(() => {});

  lastActivityTime = Date.now();

  let lastEventRecord = 0;
  const handleActivity = () => {
    const now = Date.now();
    if (now - lastEventRecord > 1000) {
      lastEventRecord = now;
      lastActivityTime = now;
    }
  };

  const activityEvents = ['pointerdown', 'pointermove', 'touchstart', 'touchmove', 'keydown', 'scroll', 'click'];
  for (const eventName of activityEvents) {
    window.addEventListener(eventName, handleActivity, { passive: true });
  }

  if (heartbeatInterval) {
    clearInterval(heartbeatInterval);
  }

  heartbeatInterval = setInterval(() => {
    if (!isVaultUnlocked()) return;

    const maxIdleMs = cachedAutoLockMinutes * 60 * 1000;
    const now = Date.now();

    if (now - lastActivityTime >= maxIdleMs) {
      lockVault();
    }
  }, 5000);

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') {
      hiddenSince = Date.now();
      window.dispatchEvent(new CustomEvent('vaultguard:mask-sensitive'));
    } else {
      if (hiddenSince && isVaultUnlocked()) {
        const awayDurationMs = Date.now() - hiddenSince;
        const maxIdleMs = cachedAutoLockMinutes * 60 * 1000;

        if (awayDurationMs >= maxIdleMs) {
          lockVault();
        } else {
          lastActivityTime = Date.now();
        }
      }
      hiddenSince = null;
    }
  });

  window.addEventListener('pagehide', () => {
    if (isVaultUnlocked()) {
      lockVault();
    }
  });
}
