/**
 * VaultGuard — Lock Screen & Enforced 24-Hour Lockout (lock-screen.js)
 * 
 * Features:
 * - Tamper-resistant 24-Hour Lockout with monotonic countdown (hh:mm:ss).
 * - Human-Centered Error Messages (clear attempt counts, warning on 1 remaining, zero contradictions).
 * - Custom inline validation (eliminates browser popup tooltips).
 * - "Reset Vault & Start Fresh" destructive recovery requiring explicit "DELETE" confirmation.
 */

import { getIcon } from '../components/icons.js';
import { unlockVault, unlockVaultWithRecoveryKey } from '../services/vault.js';
import {
  getLockoutStatus,
  recordFailedAttempt,
  checkRateLimit,
  formatLockoutDuration,
  executeDestructiveVaultReset,
} from '../services/auth-guard.js';
import { showToast } from '../components/toast.js';

import { getVaultMeta, setVaultMeta } from '../db/database.js';

/**
 * Renders the Lock Screen.
 * 
 * @param {HTMLElement} containerEl 
 * @param {(screenId: string) => void} navigate 
 */
export function renderLockScreen(containerEl, navigate) {
  let useRecoveryKeyMode = false;
  let countdownTimer = null;

  async function render() {
    if (countdownTimer) {
      clearInterval(countdownTimer);
      countdownTimer = null;
    }

    containerEl.innerHTML = '';
    const screen = document.createElement('div');
    screen.className = 'screen lock-screen';

    // Check device revocation state
    const meta = await getVaultMeta();
    if (meta && meta.isRevoked) {
      renderDeviceRevokedView(screen, meta);
      containerEl.appendChild(screen);
      return;
    }

    // Check authoritative lockout status
    const status = await getLockoutStatus();

    // 1. Wipe policy check
    if (status.isWipeTriggered) {
      showToast('Vault was reset due to security policy', 'error');
      navigate('onboarding');
      return;
    }

    // 2. 24-Hour Active Lockout View
    if (status.is24HourLockout && status.remainingSeconds > 0) {
      renderActiveLockoutView(screen, status);
      containerEl.appendChild(screen);
      return;
    }

    // 3. Normal Unlock Form View (with post-lockout reset option if expired)
    renderUnlockFormView(screen, status);
    containerEl.appendChild(screen);
  }

  function renderDeviceRevokedView(screen, meta) {
    screen.innerHTML = `
      <div class="lock-shield-badge" style="background: rgba(239, 68, 68, 0.15); color: var(--color-danger); border: 2px solid var(--color-danger);">
        ${getIcon('shield', { size: 40, strokeWidth: 2.5 })}
      </div>

      <h1 class="lock-title" style="color: var(--color-danger); margin-top: var(--space-2);">Device Revoked</h1>
      
      <p class="lock-subtitle" style="color: var(--text-secondary); max-width: 320px; line-height: 1.5; margin: 0 auto;">
        Access from this device was revoked by the vault owner. Its cloud access has been disabled and local keys cleared.
      </p>

      <div class="card" style="margin-top: var(--space-4); padding: var(--space-4); border: 1px solid rgba(239, 68, 68, 0.3); background: rgba(239, 68, 68, 0.06); text-align: left; font-size: 12px; color: var(--text-secondary); line-height: 1.5;">
        <strong style="color: var(--text-primary); display: block; margin-bottom: 4px;">Security Protection Active</strong>
        The vault encryption keys were rotated. If you have recovered this device, you must re-enroll it as a new trusted device.
      </div>

      <div style="margin-top: var(--space-6); width: 100%; display: flex; flex-direction: column; gap: var(--space-3);">
        <button type="button" class="btn btn-primary re-enroll-btn" style="width: 100%; height: 48px; font-weight: 600;">
          Re-enroll as New Trusted Device
        </button>
      </div>
    `;

    screen.querySelector('.re-enroll-btn')?.addEventListener('click', async () => {
      try {
        const { signOutCloud } = await import('../services/cloud-auth.js');
        await signOutCloud().catch(() => {});
      } catch (e) {}

      const { rotateDeviceId } = await import('../crypto/device-identity.js');
      rotateDeviceId();

      if (meta) {
        meta.isRevoked = false;
        meta.revokedAt = null;
        meta.cloudLinked = false;
        meta.encryptedVEK = null;
        await setVaultMeta(meta);
      }
      navigate('onboarding');
    });
  }

  if (typeof window !== 'undefined') {
    window.addEventListener('vaultguard:device_revoked', () => render(), { once: true });
  }

  /**
   * Renders the full 24-hour lockout state.
   */
  function renderActiveLockoutView(screen, status) {
    let secondsLeft = status.remainingSeconds;

    screen.innerHTML = `
      <div class="lock-shield-badge" style="background: rgba(239, 68, 68, 0.15); color: var(--color-danger); border: 2px solid var(--color-danger); animation: pulseGlow 2s infinite ease-in-out;">
        ${getIcon('alertTriangle', { size: 40, strokeWidth: 2.5 })}
      </div>

      <h1 class="lock-title" style="color: var(--color-danger); margin-top: var(--space-2);">Vault Locked</h1>
      
      <p class="lock-subtitle" style="color: var(--text-secondary); max-width: 320px; line-height: 1.5; margin: 0 auto;">
        Too many unsuccessful attempts were detected. VaultGuard is locked for 24 hours to protect your encrypted data.
      </p>

      <div class="card" style="margin-top: var(--space-4); padding: var(--space-4); border: 1px solid rgba(239, 68, 68, 0.3); background: rgba(239, 68, 68, 0.06); text-align: center;">
        <div style="font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--color-danger);">
          Lockout Time Remaining
        </div>
        <div class="lockout-countdown-display" style="font-size: 28px; font-family: monospace; font-weight: 700; color: var(--text-primary); margin-top: 6px; letter-spacing: 1px;">
          ${formatLockoutDuration(secondsLeft)}
        </div>
        <div style="font-size: 11px; color: var(--text-tertiary); margin-top: 4px;">
          You can try entering your master password again after the timer expires.
        </div>
      </div>

      <div style="margin-top: var(--space-6); text-align: center;">
        <div style="font-size: 11.5px; color: var(--text-tertiary); line-height: 1.4;">
          Forgot your password? Once the 24-hour timer expires, you will have the option to reset this vault and start fresh.
        </div>
      </div>
    `;

    const timerDisplay = screen.querySelector('.lockout-countdown-display');

    countdownTimer = setInterval(() => {
      secondsLeft--;
      if (secondsLeft <= 0) {
        clearInterval(countdownTimer);
        render(); // Rerender to show expired state
        return;
      }
      if (timerDisplay) {
        timerDisplay.textContent = formatLockoutDuration(secondsLeft);
      }
    }, 1000);
  }

  /**
   * Renders the interactive unlock form.
   */
  function renderUnlockFormView(screen, status) {
    const attempts = status.attempts || 0;
    const maxAttempts = status.maxAttempts || 10;
    const remainingAttempts = Math.max(0, maxAttempts - attempts);

    screen.innerHTML = `
      <div class="lock-shield-badge">
        ${useRecoveryKeyMode 
          ? getIcon('key', { size: 36, strokeWidth: 2 })
          : `<img src="/logo.png" alt="VaultGuard" style="width: 54px; height: 54px; object-fit: contain; filter: drop-shadow(0 4px 16px var(--accent-glow));" />`
        }
      </div>

      <h1 class="lock-title">VaultGuard</h1>
      <p class="lock-subtitle" style="color: var(--text-secondary);">
        ${useRecoveryKeyMode ? 'Enter your 256-bit recovery key' : 'Enter master password to unlock'}
      </p>

      <form class="lock-form" novalidate>
        <div class="lock-input-group">
          <input 
            type="${useRecoveryKeyMode ? 'text' : 'password'}" 
            class="unlock-input" 
            placeholder="${useRecoveryKeyMode ? 'ABCDE-FGHIJ-...' : 'Master password'}" 
            autocomplete="current-password" 
            autofocus 
          />
          ${!useRecoveryKeyMode ? `
            <button type="button" class="btn-icon toggle-pw-btn" title="Show/hide password" aria-label="Toggle password visibility">
              ${getIcon('eye', { size: 18 })}
            </button>
          ` : ''}
        </div>

        <!-- Custom inline validation message (avoids default browser tooltips) -->
        <div class="lock-inline-error" style="display: none; font-size: 12px; color: var(--color-danger); text-align: left; margin-top: 4px; padding-left: 4px;"></div>

        <!-- Exponential Delay Notice -->
        <div class="lock-delay-countdown" style="display: none; padding: var(--space-2); font-size: 12px; color: var(--color-danger); border-radius: var(--radius-md); background: rgba(239, 68, 68, 0.08); text-align: center;"></div>

        <!-- Attempt count message -->
        <div class="lock-attempts-warning" style="display: none; font-size: 12px; text-align: center; margin-top: var(--space-1); line-height: 1.4;"></div>

        <button type="submit" class="btn btn-primary submit-unlock-btn" style="width: 100%; margin-top: var(--space-2);">
          Unlock Vault
        </button>

        <button type="button" class="switch-unlock-mode-btn" style="color: var(--text-tertiary); font-size: var(--font-xs); margin-top: var(--space-2); background: none; border: none; cursor: pointer; text-decoration: underline;">
          ${useRecoveryKeyMode ? 'Unlock with Master Password instead' : 'Use recovery key instead'}
        </button>

        <div style="margin-top: var(--space-6); padding-top: var(--space-4); border-top: 1px solid var(--border-subtle); text-align: center;">
          <button type="button" class="btn-text reset-vault-btn" style="font-size: 11.5px; color: var(--text-tertiary); background: none; border: none; cursor: pointer; text-decoration: underline;">
            Forgot master password or want to start fresh? Reset Vault
          </button>
        </div>
      </form>
    `;

    const input = screen.querySelector('.unlock-input');
    const form = screen.querySelector('.lock-form');
    const submitBtn = screen.querySelector('.submit-unlock-btn');
    const inlineError = screen.querySelector('.lock-inline-error');
    const delayEl = screen.querySelector('.lock-delay-countdown');
    const attemptsEl = screen.querySelector('.lock-attempts-warning');
    const switchModeBtn = screen.querySelector('.switch-unlock-mode-btn');
    const togglePwBtn = screen.querySelector('.toggle-pw-btn');
    const resetVaultBtn = screen.querySelector('.reset-vault-btn');

    let pwVisible = false;
    if (togglePwBtn) {
      togglePwBtn.addEventListener('click', () => {
        pwVisible = !pwVisible;
        input.type = pwVisible ? 'text' : 'password';
        togglePwBtn.innerHTML = getIcon(pwVisible ? 'eyeOff' : 'eye', { size: 18 });
      });
    }

    switchModeBtn.addEventListener('click', () => {
      useRecoveryKeyMode = !useRecoveryKeyMode;
      render();
    });

    if (resetVaultBtn) {
      resetVaultBtn.addEventListener('click', () => {
        promptDestructiveVaultReset();
      });
    }

    // Apply intermediate exponential delay if active
    if (status.isLockedOut && !status.is24HourLockout && status.remainingSeconds > 0) {
      applyIntermediateDelay(input, submitBtn, delayEl, status.remainingSeconds);
    } else {
      input.disabled = false;
      submitBtn.disabled = false;
      setTimeout(() => input.focus(), 60);
    }

    // Attempt counter warning
    updateAttemptWarning(attemptsEl, attempts, maxAttempts);

    // Form Submission
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      inlineError.style.display = 'none';
      input.style.borderColor = '';

      const secret = input.value.trim();

      // Custom inline validation (clean, no browser speech bubbles)
      if (!secret) {
        inlineError.style.display = 'block';
        inlineError.textContent = useRecoveryKeyMode ? 'Please enter your recovery key' : 'Please enter your master password';
        input.style.borderColor = 'var(--color-danger)';
        input.focus();
        return;
      }

      if (!checkRateLimit()) {
        showToast('Please wait a moment between attempts', 'warning');
        return;
      }

      submitBtn.disabled = true;
      submitBtn.textContent = 'Decrypting...';

      try {
        if (useRecoveryKeyMode) {
          await unlockVaultWithRecoveryKey(secret);
        } else {
          await unlockVault(secret);
        }

        if (countdownTimer) clearInterval(countdownTimer);
        showToast('Vault unlocked', 'success');
        navigate('dashboard');
      } catch (err) {
        // Record failed attempt
        const result = await recordFailedAttempt();

        screen.querySelector('.lock-shield-badge').classList.remove('animate-shake');
        void screen.querySelector('.lock-shield-badge').offsetWidth;
        screen.querySelector('.lock-shield-badge').classList.add('animate-shake');

        if (result.isWiped) {
          showToast('Maximum unlock attempts exceeded. Vault was reset.', 'error');
          navigate('onboarding');
          return;
        }

        // If 24-hour lockout was triggered (attempts reached maxAttempts)
        if (result.isLockedOut24h) {
          render(); // Re-render to full 24-hour lockout screen immediately
          return;
        }

        // HCI Error Presentation
        const newAttempts = result.attempts;
        const remaining = Math.max(0, maxAttempts - newAttempts);

        input.value = '';
        input.style.borderColor = 'var(--color-danger)';
        submitBtn.disabled = false;
        submitBtn.textContent = 'Unlock Vault';

        if (remaining === 1) {
          inlineError.style.display = 'block';
          inlineError.innerHTML = `<strong>Incorrect password.</strong> 1 attempt remaining. After this attempt, VaultGuard will be locked for 24 hours.`;
        } else {
          inlineError.style.display = 'block';
          inlineError.innerHTML = `<strong>Incorrect password.</strong> You have ${remaining} attempts remaining.`;
        }
        attemptsEl.style.display = 'none';

        // Apply exponential delay if required
        if (result.delaySeconds > 0) {
          applyIntermediateDelay(input, submitBtn, delayEl, result.delaySeconds);
        } else {
          input.focus();
        }
      }
    });

    input.addEventListener('input', () => {
      inlineError.style.display = 'none';
      input.style.borderColor = '';
    });
  }

  function updateAttemptWarning(attemptsEl, attempts, maxAttempts) {
    if (!attemptsEl) return;
    if (attempts > 0 && attempts < maxAttempts) {
      const remaining = maxAttempts - attempts;
      attemptsEl.style.display = 'block';
      if (remaining === 1) {
        attemptsEl.style.color = 'var(--color-danger)';
        attemptsEl.style.fontWeight = '600';
        attemptsEl.textContent = '⚠️ 1 attempt remaining. After this attempt, VaultGuard will be locked for 24 hours.';
      } else {
        attemptsEl.style.color = 'var(--text-tertiary)';
        attemptsEl.style.fontWeight = 'normal';
        attemptsEl.textContent = `${remaining} attempts remaining before 24-hour lockout`;
      }
    } else {
      attemptsEl.style.display = 'none';
    }
  }

  function applyIntermediateDelay(input, submitBtn, delayEl, seconds) {
    let s = seconds;
    input.disabled = true;
    submitBtn.disabled = true;
    delayEl.style.display = 'block';

    const tick = () => {
      delayEl.textContent = `Too many failed attempts. Please wait ${s}s...`;
      if (s <= 0) {
        if (countdownTimer) clearInterval(countdownTimer);
        input.disabled = false;
        submitBtn.disabled = false;
        delayEl.style.display = 'none';
        input.focus();
      }
      s--;
    };

    tick();
    if (countdownTimer) clearInterval(countdownTimer);
    countdownTimer = setInterval(tick, 1000);
  }

  /**
   * Prompts destructive vault reset requiring explicit "DELETE" typed confirmation.
   */
  function promptDestructiveVaultReset() {
    const existing = document.getElementById('vaultguard-destructive-reset-modal');
    if (existing) existing.remove();

    const modal = document.createElement('div');
    modal.id = 'vaultguard-destructive-reset-modal';
    modal.className = 'modal-overlay';
    modal.style.zIndex = '10000';

    modal.innerHTML = `
      <div class="modal-dialog" style="max-width: 440px; border: 1px solid var(--color-danger); box-shadow: var(--shadow-xl);">
        <div style="display: flex; align-items: center; gap: 10px; margin-bottom: var(--space-3);">
          <div style="width: 40px; height: 40px; border-radius: 10px; background: rgba(239, 68, 68, 0.15); color: var(--color-danger); display: flex; align-items: center; justify-content: center; flex-shrink: 0;">
            ${getIcon('alertTriangle', { size: 22 })}
          </div>
          <div>
            <h2 style="font-size: var(--font-base); font-weight: 700; color: var(--color-danger); margin: 0;">
              Reset Local Vault & Start Fresh?
            </h2>
            <div style="font-size: 11px; color: var(--text-tertiary);">Local Device Reset Only</div>
          </div>
        </div>

        <div style="background: rgba(239, 68, 68, 0.08); border-left: 3px solid var(--color-danger); padding: var(--space-3); border-radius: var(--radius-sm); font-size: 11.5px; color: var(--text-secondary); line-height: 1.5; margin-bottom: var(--space-3);">
          <strong style="color: var(--color-danger);">LOCAL DELETION ONLY:</strong> Resetting will <strong>permanently erase locally saved vault entries</strong>, native AutoFill cache, and local encryption keys from this physical phone.<br/><br/>
          <strong style="color: var(--color-success, #10b981);">Cloud Data Protected:</strong> This action <strong>will NOT delete your cloud account or any entries synced to the cloud</strong>. You will start with a fresh local vault, and you can sign back into your cloud account later at any time from Cloud Settings.
        </div>

        <div style="margin-bottom: var(--space-4);">
          <label style="font-size: 11.5px; font-weight: 600; color: var(--text-primary); display: block; margin-bottom: 6px;">
            To confirm, type <span style="color: var(--color-danger); font-family: monospace; font-weight: 700; background: var(--bg-surface); padding: 1px 4px; border-radius: 3px;">DELETE</span> below:
          </label>
          <input 
            type="text" 
            class="destructive-confirm-input" 
            placeholder="Type DELETE" 
            style="width: 100%; height: 40px; padding: 0 var(--space-3); font-size: 13px; font-family: monospace; border-radius: var(--radius-md); border: 1px solid var(--border-default); background: var(--bg-elevated);"
          />
        </div>

        <div style="display: flex; gap: var(--space-2); justify-content: flex-end;">
          <button type="button" class="btn btn-secondary cancel-reset-btn">Cancel</button>
          <button type="button" class="btn btn-danger confirm-reset-btn" disabled style="background: var(--color-danger); color: #fff; opacity: 0.5;">
            Delete Local Vault & Reset App
          </button>
        </div>
      </div>
    `;

    document.body.appendChild(modal);

    const inputConfirm = modal.querySelector('.destructive-confirm-input');
    const btnConfirm = modal.querySelector('.confirm-reset-btn');
    const btnCancel = modal.querySelector('.cancel-reset-btn');

    inputConfirm.addEventListener('input', () => {
      const val = inputConfirm.value.trim();
      if (val === 'DELETE') {
        btnConfirm.disabled = false;
        btnConfirm.style.opacity = '1';
        btnConfirm.style.cursor = 'pointer';
      } else {
        btnConfirm.disabled = true;
        btnConfirm.style.opacity = '0.5';
        btnConfirm.style.cursor = 'not-allowed';
      }
    });

    btnCancel.addEventListener('click', () => {
      modal.remove();
    });

    btnConfirm.addEventListener('click', async () => {
      if (inputConfirm.value.trim() !== 'DELETE') return;
      btnConfirm.disabled = true;
      btnConfirm.textContent = 'Resetting Local Vault...';

      await executeDestructiveVaultReset();
      modal.remove();
      showToast('Local vault deleted. Starting fresh on this device.', 'info');
      navigate('onboarding');
    });

    setTimeout(() => inputConfirm.focus(), 60);
  }

  render();
}
