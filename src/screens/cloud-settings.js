/**
 * VaultGuard — Cloud Settings & Account Management Screen (cloud-settings.js)
 * 
 * Manages:
 * 1. Cloud Authentication (Sign In, Sign Up, Sign Out).
 * 2. Real-time synchronization status & manual Sync Now trigger.
 * 3. Navigation to Device Management.
 * 4. Cloud Account Disconnection & GDPR Cloud Account Deletion.
 * 5. End-to-End Zero-Knowledge Encryption Transparency Card.
 */

import { getIcon } from '../components/icons.js';
import {
  isCloudSignedIn,
  waitForCloudAuthReady,
  getCloudUserEmail,
  signUpWithEmail,
  signInWithEmail,
  signOutCloud,
  deleteCloudAccount,
  reauthenticateCloudUser,
  formatFirebaseAuthError,
} from '../services/cloud-auth.js';
import {
  getGlobalSyncStatus,
  subscribeGlobalSyncStatus,
  syncNow,
} from '../services/sync-engine.js';
import { getVaultMeta, setVaultMeta } from '../db/database.js';
import { getDeviceId } from '../crypto/device-identity.js';
import { showToast } from '../components/toast.js';
import { showConfirmModal, showPasswordPromptModal } from '../components/modal.js';
import { createSyncIndicator } from '../components/sync-indicator.js';
import {
  setupVaultCloudRecovery,
  ensureCloudVaultAndDeviceProvisioned,
  connectCloudAccountWithEnforcement,
} from '../services/device-trust.js';
import { showPaywallModal } from '../components/paywall-modal.js';
import { isPremiumActive, getSubscriptionStatus, refreshSubscriptionStatus } from '../services/subscription.js';
import { getActiveVEK, isVaultUnlocked } from '../services/vault.js';
import { isFirebaseConfigured, getSavedFirebaseConfig } from '../services/firebase-config.js';
import { showFirebaseConfigModal } from '../components/firebase-config-modal.js';

/**
 * Renders the Cloud Settings Screen.
 * 
 * @param {HTMLElement} containerEl 
 * @param {(screenId: string, params?: object) => void} navigate 
 */
export async function renderCloudSettings(containerEl, navigate) {
  containerEl.innerHTML = '';

  const screen = document.createElement('div');
  screen.className = 'screen';

  // 1. Header
  const header = document.createElement('header');
  header.className = 'app-header';
  header.innerHTML = `
    <div style="display: flex; align-items: center; gap: var(--space-3, 10px);">
      <button type="button" class="btn-icon back-btn" id="cloud-settings-back" aria-label="Back">
        ${getIcon('arrowLeft', { size: 20 })}
      </button>
      <div class="header-title">
        <span style="color: var(--accent-primary); display: flex;">${getIcon('cloud', { size: 22 })}</span>
        <span>Cloud Sync</span>
      </div>
    </div>
    <div style="display: flex; align-items: center; gap: var(--space-2, 8px);">
      <div id="header-sync-pill"></div>
    </div>
  `;
  screen.appendChild(header);

  header.querySelector('#cloud-settings-back').addEventListener('click', () => {
    navigate('settings');
  });

  const syncPill = createSyncIndicator({ showLabel: false });
  header.querySelector('#header-sync-pill').appendChild(syncPill);

  // 2. Content Container
  const content = document.createElement('div');
  content.className = 'screen-container';
  content.style.gap = 'var(--space-4, 16px)';
  content.style.paddingBottom = 'var(--space-12, 48px)';
  screen.appendChild(content);

  containerEl.appendChild(screen);

  await waitForCloudAuthReady();
  const meta = await getVaultMeta();
  const signedIn = isCloudSignedIn();
  const isLinked = Boolean(meta?.cloudLinked && signedIn && !meta?.isRevoked);

  // If local vault is unlinked or marked revoked, force signed-out UI
  if (!isLinked) {
    if (signedIn && (!meta?.cloudLinked || meta?.isRevoked)) {
      await signOutCloud().catch(() => {});
    }
    renderAuthForms(content, navigate);
  } else {
    await renderConnectedView(content, navigate);
  }
}

/**
 * Renders Sign In / Sign Up forms when cloud is disconnected.
 * 
 * @param {HTMLElement} content 
 * @param {(screenId: string) => void} navigate 
 */
function renderAuthForms(content, navigate) {
  let isSignUpMode = false;
  const configured = isFirebaseConfigured();

  if (!configured) {
    const unconfiguredNotice = document.createElement('div');
    unconfiguredNotice.id = 'firebase-unconfigured-banner';
    unconfiguredNotice.className = 'card';
    unconfiguredNotice.style.background = 'rgba(245, 158, 11, 0.08)';
    unconfiguredNotice.style.border = '1px solid rgba(245, 158, 11, 0.3)';
    unconfiguredNotice.style.borderRadius = 'var(--radius-lg, 12px)';
    unconfiguredNotice.style.padding = 'var(--space-4, 14px)';
    unconfiguredNotice.style.display = 'flex';
    unconfiguredNotice.style.gap = 'var(--space-3, 12px)';
    unconfiguredNotice.style.alignItems = 'flex-start';

    unconfiguredNotice.innerHTML = `
      <span style="color: var(--status-warning, #f59e0b); margin-top: 2px;">
        ${getIcon('alertTriangle', { size: 22 })}
      </span>
      <div style="flex: 1; font-size: var(--font-size-xs, 12px); line-height: 1.5; color: var(--text-secondary, #cbd5e1);">
        <strong style="color: #f59e0b; font-size: var(--font-size-sm, 13px); display: block; margin-bottom: 2px;">
          Firebase Cloud Setup Required
        </strong>
        Multi-device sync requires connecting your Firebase project credentials. Tap below to paste your Firebase web config or enter your project keys.
        <button type="button" class="btn btn-secondary configure-fb-cta-btn" style="width: 100%; margin-top: 10px; height: 38px; justify-content: center; font-size: 12px; font-weight: 600;">
          ${getIcon('settings', { size: 15 })} Configure Firebase Project
        </button>
      </div>
    `;
    content.appendChild(unconfiguredNotice);

    unconfiguredNotice.querySelector('.configure-fb-cta-btn').addEventListener('click', () => {
      showFirebaseConfigModal({
        onSaved: () => {
          renderCloudSettings(content.parentElement.parentElement, navigate);
        }
      });
    });
  }

  const authCard = document.createElement('div');
  authCard.className = 'card';
  authCard.style.padding = 'var(--space-5, 20px)';
  authCard.style.display = 'flex';
  authCard.style.flexDirection = 'column';
  authCard.style.gap = 'var(--space-4, 16px)';

  // Security Explainer Box
  const explainerBox = document.createElement('div');
  explainerBox.style.background = 'var(--bg-surface, rgba(99, 102, 241, 0.08))';
  explainerBox.style.border = '1px solid var(--border-subtle)';
  explainerBox.style.borderRadius = 'var(--radius-lg, 12px)';
  explainerBox.style.padding = 'var(--space-4, 14px)';
  explainerBox.style.display = 'flex';
  explainerBox.style.gap = 'var(--space-3, 12px)';
  explainerBox.style.alignItems = 'flex-start';

  explainerBox.innerHTML = `
    <span style="color: var(--accent-primary, #818cf8); margin-top: 2px;">
      ${getIcon('shield', { size: 22 })}
    </span>
    <div style="font-size: var(--font-size-xs, 12px); line-height: 1.5; color: var(--text-secondary);">
      <strong style="color: var(--text-primary); font-size: var(--font-size-sm, 13px); display: block; margin-bottom: 2px;">
        Zero-Knowledge End-to-End Encryption
      </strong>
      All credentials, card numbers, and notes are encrypted locally with your Master Password before syncing. Google and VaultGuard cannot read your vault.
    </div>
  `;
  content.appendChild(explainerBox);

  // Tab Switcher
  const tabContainer = document.createElement('div');
  tabContainer.style.display = 'flex';
  tabContainer.style.background = 'var(--bg-hover, rgba(0, 0, 0, 0.04))';
  tabContainer.style.border = '1px solid var(--border-subtle)';
  tabContainer.style.padding = '4px';
  tabContainer.style.borderRadius = 'var(--radius-lg, 12px)';
  tabContainer.style.gap = '4px';

  tabContainer.innerHTML = `
    <button type="button" class="tab-btn sign-in-tab active" style="
      flex: 1;
      padding: 8px;
      border: none;
      border-radius: 8px;
      font-weight: 600;
      font-size: var(--font-size-sm, 13px);
      background: var(--bg-elevated);
      color: var(--text-primary);
      box-shadow: var(--shadow-sm);
      cursor: pointer;
      transition: all var(--duration-fast, 150ms) ease;
    ">Sign In</button>
    <button type="button" class="tab-btn sign-up-tab" style="
      flex: 1;
      padding: 8px;
      border: none;
      border-radius: 8px;
      font-weight: 500;
      font-size: var(--font-size-sm, 13px);
      background: transparent;
      color: var(--text-secondary);
      box-shadow: none;
      cursor: pointer;
      transition: all var(--duration-fast, 150ms) ease;
    ">Create Account</button>
  `;
  authCard.appendChild(tabContainer);

  // Form Fields
  const form = document.createElement('form');
  form.className = 'cloud-auth-form';
  form.noValidate = true;
  form.style.display = 'flex';
  form.style.flexDirection = 'column';
  form.style.gap = 'var(--space-3, 12px)';

  form.innerHTML = `
    <div class="form-group">
      <label class="form-label" for="cloud-email">Email Address</label>
      <input type="email" id="cloud-email" class="form-input" placeholder="you@example.com" autocomplete="email" required />
    </div>

    <div class="form-group">
      <label class="form-label" for="cloud-password">Cloud Account Password</label>
      <div style="position: relative;">
        <input type="password" id="cloud-password" class="form-input" placeholder="••••••••••••" autocomplete="current-password" required style="padding-right: 40px;" />
        <button type="button" class="btn-icon toggle-cloud-pw" style="position: absolute; right: 8px; top: 50%; transform: translateY(-50%);" aria-label="Toggle password visibility">
          ${getIcon('eye', { size: 18 })}
        </button>
      </div>
      <span style="font-size: var(--font-size-xs, 11px); color: var(--text-tertiary, #64748b); margin-top: 4px; display: block;">
        Used to log into your cloud account.
      </span>
    </div>

    <div class="form-group master-pw-group" style="display: flex; flex-direction: column;">
      <div style="display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 4px;">
        <label class="form-label" for="cloud-master-pw" style="margin-bottom: 0;">Vault Master Password</label>
        <label style="font-size: 11px; color: var(--accent-primary); display: flex; align-items: center; gap: 4px; cursor: pointer; user-select: none;">
          <input type="checkbox" id="same-as-cloud-chk" checked style="cursor: pointer; accent-color: var(--accent-primary);" />
          Same as cloud password
        </label>
      </div>
      <div class="custom-master-pw-wrapper" style="position: relative; display: none;">
        <input type="password" id="cloud-master-pw" class="form-input" placeholder="Enter your Vault Master Password" autocomplete="current-password" style="padding-right: 40px;" />
        <button type="button" class="btn-icon toggle-master-pw" style="position: absolute; right: 8px; top: 50%; transform: translateY(-50%);" aria-label="Toggle password visibility">
          ${getIcon('eye', { size: 18 })}
        </button>
      </div>
      <span style="font-size: var(--font-size-xs, 11px); color: var(--text-tertiary, #64748b); margin-top: 4px; display: block; line-height: 1.3;">
        The Master Password protecting your vault. Required to decrypt your synced entries.
      </span>
    </div>

    <button type="submit" class="btn btn-primary submit-auth-btn" style="width: 100%; height: 46px; margin-top: var(--space-2, 8px); justify-content: center;">
      Sign In & Connect Sync
    </button>
  `;
  authCard.appendChild(form);

  content.appendChild(authCard);

  // Tab switching logic
  const signInTab = tabContainer.querySelector('.sign-in-tab');
  const signUpTab = tabContainer.querySelector('.sign-up-tab');
  const submitBtn = form.querySelector('.submit-auth-btn');
  const masterPwGroup = form.querySelector('.master-pw-group');
  const sameAsCloudChk = form.querySelector('#same-as-cloud-chk');
  const customMasterPwWrapper = form.querySelector('.custom-master-pw-wrapper');
  const masterPwInput = form.querySelector('#cloud-master-pw');

  sameAsCloudChk.addEventListener('change', () => {
    if (sameAsCloudChk.checked) {
      customMasterPwWrapper.style.display = 'none';
      masterPwInput.removeAttribute('required');
      masterPwInput.value = '';
    } else {
      customMasterPwWrapper.style.display = 'block';
      masterPwInput.setAttribute('required', 'true');
      masterPwInput.focus();
    }
  });

  signInTab.addEventListener('click', () => {
    isSignUpMode = false;
    signInTab.classList?.add?.('active');
    signUpTab.classList?.remove?.('active');
    signInTab.style.background = 'var(--bg-elevated)';
    signInTab.style.color = 'var(--text-primary)';
    signInTab.style.fontWeight = '600';
    signInTab.style.boxShadow = 'var(--shadow-sm)';
    signUpTab.style.background = 'transparent';
    signUpTab.style.color = 'var(--text-secondary)';
    signUpTab.style.fontWeight = '500';
    signUpTab.style.boxShadow = 'none';
    submitBtn.textContent = 'Sign In & Connect Sync';
    masterPwGroup.style.display = 'flex';
  });

  signUpTab.addEventListener('click', () => {
    isSignUpMode = true;
    signUpTab.classList?.add?.('active');
    signInTab.classList?.remove?.('active');
    signUpTab.style.background = 'var(--bg-elevated)';
    signUpTab.style.color = 'var(--text-primary)';
    signUpTab.style.fontWeight = '600';
    signUpTab.style.boxShadow = 'var(--shadow-sm)';
    signInTab.style.background = 'transparent';
    signInTab.style.color = 'var(--text-secondary)';
    signInTab.style.fontWeight = '500';
    signInTab.style.boxShadow = 'none';
    submitBtn.textContent = 'Create Account & Enable Sync';
    masterPwGroup.style.display = 'none';
  });

  // Toggle password visibility
  const pwInput = form.querySelector('#cloud-password');
  const togglePwBtn = form.querySelector('.toggle-cloud-pw');
  togglePwBtn.addEventListener('click', () => {
    const isPassword = pwInput.type === 'password';
    pwInput.type = isPassword ? 'text' : 'password';
    togglePwBtn.innerHTML = getIcon(isPassword ? 'eyeOff' : 'eye', { size: 18 });
  });

  const toggleMasterPwBtn = form.querySelector('.toggle-master-pw');
  if (toggleMasterPwBtn) {
    toggleMasterPwBtn.addEventListener('click', () => {
      const isPassword = masterPwInput.type === 'password';
      masterPwInput.type = isPassword ? 'text' : 'password';
      toggleMasterPwBtn.innerHTML = getIcon(isPassword ? 'eyeOff' : 'eye', { size: 18 });
    });
  }

  // Submit Handler
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = form.querySelector('#cloud-email').value.trim();
    const password = pwInput.value;

    if (!email || !password) {
      showToast('Please enter both email and password', 'error');
      return;
    }

    const effectiveMasterPassword = isSignUpMode
      ? password
      : (sameAsCloudChk.checked ? password : masterPwInput.value);

    if (!isSignUpMode && !sameAsCloudChk.checked && !effectiveMasterPassword) {
      showToast('Please enter your Vault Master Password to decrypt your entries', 'error');
      return;
    }

    if (!isFirebaseConfigured()) {
      showToast('Please configure your Firebase project credentials first', 'warning');
      showFirebaseConfigModal({
        onSaved: () => {
          renderCloudSettings(content.parentElement.parentElement, navigate);
        }
      });
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = isSignUpMode ? 'Creating account & linking...' : 'Signing in & syncing...';

    try {
      if (isSignUpMode) {
        await signUpWithEmail(email, password);
      }

      await connectCloudAccountWithEnforcement({
        email,
        password,
        masterPassword: effectiveMasterPassword,
        deviceName: 'Android Device',
      });

      showToast(isSignUpMode ? 'Cloud account created & vault linked!' : 'Signed in & vault synchronized!', 'success');

      // Re-render connected view
      renderCloudSettings(content.parentElement.parentElement, navigate);
    } catch (err) {
      submitBtn.disabled = false;
      submitBtn.textContent = isSignUpMode ? 'Create Account & Enable Sync' : 'Sign In & Connect Sync';

      const isLimitError = err.code === 'DEVICE_LIMIT_EXCEEDED';

      if (isLimitError) {
        showToast('Multi-device sync requires VaultGuard Pro', 'warning');
        showPaywallModal({
          userId: err.userId || null,
          currentDeviceCount: err.currentCount || 1,
          maxDevices: err.maxAllowed || 1,
          onUpgraded: async () => {
            showToast('Account upgraded! Connecting device...', 'info');
            try {
              await connectCloudAccountWithEnforcement({
                email,
                password,
                masterPassword: effectiveMasterPassword,
                deviceName: 'Android Device',
              });
              showToast('Device enrolled and synchronized successfully!', 'success');
              renderCloudSettings(content.parentElement.parentElement, navigate);
            } catch (retryErr) {
              showToast(retryErr.message || 'Connection failed', 'error');
            }
          },
          onDismiss: async () => {
            try {
              const { getSubscriptionStatus, PLANS } = await import('../services/subscription.js');
              if (getSubscriptionStatus().plan !== PLANS.PRO) {
                const { signOutCloud } = await import('../services/cloud-auth.js');
                await signOutCloud().catch(() => {});
              }
            } catch (e) {}
            renderCloudSettings(content.parentElement.parentElement, navigate);
          }
        });
      } else if (err.message && err.message.includes('Master Password incorrect')) {
        sameAsCloudChk.checked = false;
        customMasterPwWrapper.style.display = 'block';
        masterPwInput.setAttribute('required', 'true');
        masterPwInput.value = '';
        masterPwInput.focus();

        const masterPasswordPrompt = await showPasswordPromptModal({
          title: 'Enter Vault Master Password',
          subtitle: 'The cloud password did not unwrap your vault. Please enter the Master Password used for your cloud vault to decrypt your credentials.',
          placeholder: 'Vault Master Password',
          confirmText: 'Decrypt & Link',
        });

        if (masterPasswordPrompt) {
          submitBtn.disabled = true;
          submitBtn.textContent = 'Decrypting & linking vault...';
          try {
            await connectCloudAccountWithEnforcement({
              email,
              password,
              masterPassword: masterPasswordPrompt,
              deviceName: 'Android Device',
            });
            showToast('Signed in & vault synchronized!', 'success');
            renderCloudSettings(content.parentElement.parentElement, navigate);
            return;
          } catch (retryErr) {
            submitBtn.disabled = false;
            submitBtn.textContent = isSignUpMode ? 'Create Account & Enable Sync' : 'Sign In & Connect Sync';
            showToast(formatFirebaseAuthError(retryErr), 'error');
            return;
          }
        }
      } else {
        console.error('[VaultGuard] Cloud connect error:', err);
        showToast(formatFirebaseAuthError(err), 'error');
      }
    }
  });
}

/**
 * Renders connected cloud status and management options.
 * 
 * @param {HTMLElement} content 
 * @param {(screenId: string) => void} navigate 
 */
async function renderConnectedView(content, navigate) {
  const email = getCloudUserEmail() || 'Connected User';
  const deviceId = await getDeviceId();
  const shortDeviceId = deviceId ? `${deviceId.slice(0, 8)}...${deviceId.slice(-6)}` : 'Unknown';

  // Ensure cloud vault & device documents are provisioned in Firestore, and trigger sync
  ensureCloudVaultAndDeviceProvisioned()
    .then(async () => {
      const { syncNow } = await import('../services/sync-engine.js');
      await syncNow().catch(() => {});
    })
    .catch((err) => {
      console.warn('[VaultGuard] Provisioning note:', err.message);
      if (err.code === 'DEVICE_REVOKED') {
        showToast('This device was revoked by the vault owner.', 'error');
        renderCloudSettings(content.parentElement.parentElement, navigate);
      }
    });

  // Always refresh real-time subscription status from Firestore user document
  await refreshSubscriptionStatus().catch(() => {});

  const subStatus = getSubscriptionStatus();
  const isPro = isPremiumActive();

  // 1. Account Status Card
  const accountCard = document.createElement('div');
  accountCard.className = 'card';
  accountCard.style.padding = 'var(--space-5, 20px)';
  accountCard.style.display = 'flex';
  accountCard.style.flexDirection = 'column';
  accountCard.style.gap = 'var(--space-3, 12px)';

  accountCard.innerHTML = `
    <div style="display: flex; justify-content: space-between; align-items: center;">
      <div style="display: flex; align-items: center; gap: var(--space-3, 10px);">
        <div style="
          width: 40px;
          height: 40px;
          border-radius: 50%;
          background: rgba(16, 185, 129, 0.15);
          display: flex;
          align-items: center;
          justify-content: center;
          color: #10b981;
        ">
          ${getIcon('checkCircle', { size: 22 })}
        </div>
        <div>
          <span style="font-size: var(--font-size-xs, 12px); color: var(--text-secondary, #94a3b8); display: block;">Cloud Connected</span>
          <strong style="font-size: var(--font-size-sm, 14px); color: var(--text-primary, #ffffff); word-break: break-all;">${email}</strong>
        </div>
      </div>
      <span style="
        font-size: var(--font-size-xs, 11px);
        font-weight: 700;
        padding: 3px 8px;
        border-radius: 9999px;
        background: ${isPro ? 'rgba(139, 92, 246, 0.2)' : 'rgba(255, 255, 255, 0.08)'};
        color: ${isPro ? '#c4b5fd' : '#94a3b8'};
        border: 1px solid ${isPro ? 'rgba(139, 92, 246, 0.4)' : 'rgba(255, 255, 255, 0.1)'};
      ">
        ${isPro ? 'PRO PLAN' : 'FREE TIER'}
      </span>
    </div>

    <div style="
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid rgba(255, 255, 255, 0.06);
      border-radius: var(--radius-lg, 12px);
      padding: var(--space-3, 12px);
      display: flex;
      flex-direction: column;
      gap: var(--space-2, 8px);
      margin-top: var(--space-2, 6px);
    ">
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <span style="font-size: var(--font-size-xs, 12px); color: var(--text-secondary, #94a3b8);">This Device ID</span>
        <code style="font-size: var(--font-size-xs, 11px); color: var(--accent-primary, #818cf8); background: rgba(99, 102, 241, 0.1); padding: 2px 6px; border-radius: 4px;">${shortDeviceId}</code>
      </div>
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <span style="font-size: var(--font-size-xs, 12px); color: var(--text-secondary, #94a3b8);">Device Capacity</span>
        <span style="font-size: var(--font-size-xs, 12px); font-weight: 600; color: ${isPro ? '#a78bfa' : '#94a3b8'};">
          ${isPro ? 'Up to 10 Devices' : '1 Device (Upgrade for Multi-Device)'}
        </span>
      </div>
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <span style="font-size: var(--font-size-xs, 12px); color: var(--text-secondary, #94a3b8);">Sync Status</span>
        <span id="connected-sync-label" style="font-size: var(--font-size-xs, 12px); font-weight: 600; color: #10b981;">Connected</span>
      </div>
    </div>
  `;
  content.appendChild(accountCard);

  // 2. Sync Operations Card
  const operationsCard = document.createElement('div');
  operationsCard.className = 'card';
  operationsCard.style.padding = 'var(--space-4, 16px)';
  operationsCard.style.display = 'flex';
  operationsCard.style.flexDirection = 'column';
  operationsCard.style.gap = 'var(--space-3, 10px)';

  operationsCard.innerHTML = `
    ${!isPro ? `
      <button type="button" class="btn upgrade-pro-card-btn" style="
        justify-content: space-between;
        width: 100%;
        height: 48px;
        background: linear-gradient(135deg, rgba(99, 102, 241, 0.2), rgba(168, 85, 247, 0.25));
        border: 1px solid rgba(139, 92, 246, 0.4);
        color: #ffffff;
        font-weight: 600;
        cursor: pointer;
      ">
        <div style="display: flex; align-items: center; gap: var(--space-3, 10px);">
          <span style="color: #a78bfa;">${getIcon('sparkles', { size: 18 })}</span>
          <span style="font-size: var(--font-size-sm, 14px);">Upgrade to VaultGuard Pro</span>
        </div>
        <span style="font-size: var(--font-size-xs, 11px); color: #c4b5fd; background: rgba(139, 92, 246, 0.3); padding: 3px 8px; border-radius: 9999px;">Unlock Multi-Device Sync</span>
      </button>
    ` : ''}

    <button type="button" class="btn btn-secondary sync-now-btn" style="justify-content: space-between; width: 100%; height: 46px;">
      <div style="display: flex; align-items: center; gap: var(--space-3, 10px);">
        <span style="color: var(--accent-primary, #818cf8);">${getIcon('refreshCw', { size: 18 })}</span>
        <span style="font-weight: 600; font-size: var(--font-size-sm, 14px);">Synchronize Now</span>
      </div>
      <span style="font-size: var(--font-size-xs, 11px); color: var(--text-tertiary, #64748b);">Push / Pull</span>
    </button>

    <button type="button" class="btn btn-secondary manage-devices-btn" style="justify-content: space-between; width: 100%; height: 46px;">
      <div style="display: flex; align-items: center; gap: var(--space-3, 10px);">
        <span style="color: var(--accent-primary, #818cf8);">${getIcon('smartphone', { size: 18 })}</span>
        <span style="font-weight: 600; font-size: var(--font-size-sm, 14px);">Manage Trusted Devices</span>
      </div>
      <span style="font-size: var(--font-size-xs, 12px); color: var(--text-tertiary);">${getIcon('chevronRight', { size: 16 })}</span>
    </button>

    <button type="button" class="btn btn-secondary setup-cloud-recovery-btn" style="justify-content: space-between; width: 100%; height: 46px;">
      <div style="display: flex; align-items: center; gap: var(--space-3, 10px);">
        <span style="color: var(--accent-primary, #818cf8);">${getIcon('key', { size: 18 })}</span>
        <span style="font-weight: 600; font-size: var(--font-size-sm, 14px);">Backup Recovery Key to Cloud</span>
      </div>
      <span style="font-size: var(--font-size-xs, 11px); color: var(--text-tertiary, #64748b);">Encrypted</span>
    </button>
  `;
  content.appendChild(operationsCard);

  const upgradeBtn = operationsCard.querySelector('.upgrade-pro-card-btn');
  if (upgradeBtn) {
    upgradeBtn.addEventListener('click', () => {
      showPaywallModal({
        currentDeviceCount: 1,
        maxDevices: 1,
        onUpgraded: () => {
          renderCloudSettings(content.parentElement.parentElement, navigate);
        }
      });
    });
  }

  // Sync Now handler
  operationsCard.querySelector('.sync-now-btn').addEventListener('click', async () => {
    if (typeof navigator !== 'undefined' && !navigator.onLine) {
      showToast('Offline — Changes are saved locally on this device', 'warning');
      return;
    }

    showToast('Syncing vault with cloud...', 'info');
    try {
      await ensureCloudVaultAndDeviceProvisioned().catch((err) => {
        console.warn('[CloudSettings] Provisioning note:', err.message);
      });
      const res = await syncNow({ forceAll: true });
      if (res.lastError && res.lastError.includes('Offline')) {
        showToast('Offline — Changes saved locally', 'info');
      } else if (res.failed > 0) {
        const detail = res.lastError ? ` (${res.lastError})` : '';
        showToast(`Sync completed with ${res.failed} retries${detail}`, 'warning');
      } else {
        showToast('Sync completed successfully', 'success');
      }
    } catch (e) {
      showToast(e.message || 'Sync failed', 'error');
    }
  });

  // Manage Devices handler
  operationsCard.querySelector('.manage-devices-btn').addEventListener('click', () => {
    navigate('device-management');
  });

  // Setup Cloud Recovery Key handler
  operationsCard.querySelector('.setup-cloud-recovery-btn').addEventListener('click', async () => {
    const meta = await getVaultMeta();
    if (!meta || !meta.vaultId) {
      showToast('Vault metadata not found', 'error');
      return;
    }

    const recoveryKey = await showPasswordPromptModal({
      title: 'Backup Recovery Key to Cloud',
      message: 'Enter your 24-word or alphanumeric Recovery Key. It will be encrypted with PBKDF2 (600,000 iterations) before saving to the cloud.',
      confirmText: 'Encrypt & Save',
      cancelText: 'Cancel',
      inputType: 'text',
      placeholder: 'Paste your recovery key here...',
    });

    if (recoveryKey) {
      try {
        await setupVaultCloudRecovery({
          vaultId: meta.vaultId,
          recoveryKey: recoveryKey.trim(),
        });
        showToast('Recovery key safely encrypted and saved to cloud!', 'success');
      } catch (err) {
        showToast(err.message || 'Failed to save cloud recovery key', 'error');
      }
    }
  });

  // 3. Danger Zone Card (Disconnect & GDPR Account Deletion)
  const dangerCard = document.createElement('div');
  dangerCard.className = 'card';
  dangerCard.style.padding = 'var(--space-4, 16px)';
  dangerCard.style.border = '1px solid rgba(239, 68, 68, 0.2)';
  dangerCard.style.display = 'flex';
  dangerCard.style.flexDirection = 'column';
  dangerCard.style.gap = 'var(--space-3, 10px)';

  dangerCard.innerHTML = `
    <span style="font-size: var(--font-size-xs, 12px); font-weight: 700; color: #ef4444; text-transform: uppercase; letter-spacing: 0.05em;">
      Cloud Account Actions
    </span>

    <button type="button" class="btn btn-secondary disconnect-cloud-btn" style="justify-content: space-between; width: 100%; height: 44px;">
      <span style="color: var(--text-primary); font-weight: 600; font-size: var(--font-size-sm, 13px);">Disconnect Cloud Account</span>
      <span style="font-size: var(--font-size-xs, 11px); color: var(--text-secondary);">Keep Local Vault</span>
    </button>

    <button type="button" class="btn btn-secondary delete-cloud-btn" style="justify-content: space-between; width: 100%; height: 44px; border-color: rgba(239, 68, 68, 0.3);">
      <span style="color: #ef4444; font-weight: 600; font-size: var(--font-size-sm, 13px);">Delete Cloud Account & Data</span>
      <span style="font-size: var(--font-size-xs, 11px); color: #ef4444;">GDPR Purge</span>
    </button>
  `;
  content.appendChild(dangerCard);

  // Disconnect Cloud Handler
  dangerCard.querySelector('.disconnect-cloud-btn').addEventListener('click', async () => {
    const confirm = await showConfirmModal({
      title: 'Disconnect Cloud Sync?',
      message: 'Your vault will continue to work locally on this device. Cloud sync will be disabled.',
      confirmText: 'Disconnect',
      cancelText: 'Cancel',
      isDanger: false,
    });

    if (confirm) {
      await signOutCloud();
      const meta = await getVaultMeta();
      if (meta) {
        meta.cloudLinked = false;
        await setVaultMeta(meta);
      }
      showToast('Cloud account disconnected', 'info');
      renderCloudSettings(content.parentElement.parentElement, navigate);
    }
  });

  // Delete Cloud Account Handler (GDPR)
  dangerCard.querySelector('.delete-cloud-btn').addEventListener('click', async () => {
    const confirm = await showConfirmModal({
      title: 'Permanently Delete Cloud Account & Vault?',
      message: 'This is a complete GDPR purge. This will permanently delete your cloud account, purge all vault entries and devices from Firestore, and erase all local vault data from this device. Once deleted, this data will never exist again.',
      confirmText: 'Permanently Purge Everything',
      cancelText: 'Cancel',
      isDanger: true,
    });

    if (confirm) {
      try {
        await deleteCloudAccount();
        showToast('Account and all vault data permanently erased', 'success');
        navigate('onboarding');
      } catch (err) {
        if (err.code === 'auth/requires-recent-login' || err.message?.includes('requires-recent-login')) {
          // Re-authenticate prompt for security-sensitive action
          const password = await showPasswordPromptModal({
            title: 'Verify Password to Delete',
            message: 'Deleting your account is security-sensitive. Please enter your cloud account password to confirm your identity:',
            confirmText: 'Verify & Delete Account',
            cancelText: 'Cancel',
            isDanger: true,
          });

          if (password) {
            try {
              await reauthenticateCloudUser(password);
              await deleteCloudAccount();
              showToast('Account and all vault data permanently erased', 'success');
              navigate('onboarding');
            } catch (reauthErr) {
              showToast(reauthErr.message || 'Verification failed. Account not deleted.', 'error');
            }
          }
        } else {
          showToast(err.message || 'Failed to delete cloud account', 'error');
        }
      }
    }
  });
}
