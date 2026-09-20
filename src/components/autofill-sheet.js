/**
 * VaultGuard — Android AutoFill & AutoSave Sheets (autofill-sheet.js)
 * 
 * Provides native-styled Android AutoFill overlays:
 * 1. AutoFill Account Selector Sheet (for multiple or single accounts)
 * 2. AutoSave Prompt Sheet (for saving newly detected signups/logins)
 */

import { getIcon } from './icons.js';
import { getAppNameFromPackage } from '../services/autofill.js';
import { showReauthModal } from './modal.js';
import { getActiveVEK } from '../services/vault.js';
import { retrieveCredentialForAutofill, autoSaveCredential } from '../services/autofill.js';
import { showToast } from './toast.js';

/**
 * Displays the Android AutoFill Account Selector bottom sheet.
 * 
 * @param {object} params
 * @param {string} params.packageId - Android Package Name
 * @param {string} [params.domain] - Requesting domain
 * @param {Array<object>} params.matchingAccounts - Matched credentials from vault
 * @param {object} params.targetInputs - { usernameInput, passwordInput }
 * @param {boolean} [params.requireAuth=true] - Whether biometric/master password re-auth is enforced
 * @param {() => void} [params.onFilled] - Callback after successful fill
 * @returns {Promise<boolean>} Resolves true if filled, false if dismissed
 */
export function showAutofillSheet({
  packageId = '',
  domain = '',
  matchingAccounts = [],
  targetInputs = {},
  requireAuth = true,
  onFilled,
}) {
  return new Promise((resolve) => {
    const existing = document.getElementById('vaultguard-autofill-sheet');
    if (existing) existing.remove();

    const appName = getAppNameFromPackage(packageId);
    const identifierText = packageId || domain || 'Application';

    const overlay = document.createElement('div');
    overlay.id = 'vaultguard-autofill-sheet';
    overlay.className = 'autofill-sheet-overlay';

    overlay.innerHTML = `
      <div class="autofill-sheet-card" role="dialog" aria-modal="true">
        <div class="autofill-sheet-handle"></div>

        <div class="autofill-sheet-header">
          <div class="autofill-brand-row">
            <div class="autofill-brand-icon">
              ${getIcon('shieldCheck', { size: 18, color: '#ffffff' })}
            </div>
            <div class="autofill-brand-titles">
              <div class="autofill-brand-name">VaultGuard AutoFill</div>
              <div class="autofill-target-app">
                <span>${escapeHtml(appName)}</span>
                <span class="autofill-package-tag">${escapeHtml(identifierText)}</span>
              </div>
            </div>
            <button type="button" class="btn-icon autofill-close-btn" title="Close">
              ${getIcon('x', { size: 18 })}
            </button>
          </div>
        </div>

        <div class="autofill-sheet-body">
          <div class="autofill-accounts-label">
            ${matchingAccounts.length > 1 ? `Select account to fill (${matchingAccounts.length} saved):` : 'Saved credential detected:'}
          </div>

          <div class="autofill-accounts-list">
            ${matchingAccounts.map((acc, index) => `
              <div class="autofill-account-item" data-index="${index}" role="button" tabindex="0">
                <div class="autofill-account-avatar">
                  ${(acc.username || acc.title || 'A').charAt(0).toUpperCase()}
                </div>
                <div class="autofill-account-info">
                  <div class="autofill-account-username">${escapeHtml(acc.username || 'No Username')}</div>
                  <div class="autofill-account-title">${escapeHtml(acc.title)}</div>
                </div>
                <div class="autofill-account-action">
                  ${getIcon('key', { size: 16, color: 'var(--accent-primary)' })}
                </div>
              </div>
            `).join('')}
          </div>
        </div>

        <div class="autofill-sheet-footer">
          <span class="autofill-zero-knowledge-badge">
            ${getIcon('lock', { size: 12 })} Zero-knowledge AES-GCM
          </span>
          <button type="button" class="btn btn-secondary autofill-cancel-btn">Cancel</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);

    const closeSheet = () => {
      overlay.classList.add('closing');
      setTimeout(() => {
        overlay.remove();
        resolve(false);
      }, 200);
    };

    overlay.querySelector('.autofill-close-btn').addEventListener('click', closeSheet);
    overlay.querySelector('.autofill-cancel-btn').addEventListener('click', closeSheet);
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) closeSheet();
    });

    // Account selection
    overlay.querySelectorAll('.autofill-account-item').forEach((itemEl) => {
      itemEl.addEventListener('click', async () => {
        const index = parseInt(itemEl.dataset.index, 10);
        const account = matchingAccounts[index];
        if (!account) return;

        // Step 1: Enforce authentication before accessing sensitive credential
        if (requireAuth) {
          const authenticated = await showReauthModal(`autofill credentials for ${appName}`);
          if (!authenticated) return;
        }

        try {
          const vek = getActiveVEK();
          const fullCred = await retrieveCredentialForAutofill(account.id, vek);

          // Step 2: Fill target inputs directly without clipboard
          if (targetInputs.usernameInput && fullCred.username) {
            targetInputs.usernameInput.value = fullCred.username;
            targetInputs.usernameInput.dispatchEvent(new Event('input', { bubbles: true }));
            targetInputs.usernameInput.dispatchEvent(new Event('change', { bubbles: true }));
          }

          if (targetInputs.passwordInput && fullCred.password) {
            targetInputs.passwordInput.value = fullCred.password;
            targetInputs.passwordInput.dispatchEvent(new Event('input', { bubbles: true }));
            targetInputs.passwordInput.dispatchEvent(new Event('change', { bubbles: true }));
          }

          showToast(`AutoFilled credentials for ${appName}`, 'success');

          if (onFilled) onFilled(fullCred);

          overlay.classList.add('closing');
          setTimeout(() => {
            overlay.remove();
            resolve(true);
          }, 200);
        } catch (err) {
          showToast(err.message || 'AutoFill failed', 'error');
        }
      });
    });
  });
}

/**
 * Displays the Android AutoSave Prompt bottom sheet when a new account signup or login is detected.
 * 
 * @param {object} params
 * @param {string} params.packageId - Android package name
 * @param {string} [params.url] - Website URL
 * @param {string} params.username - Detected username or email
 * @param {string} params.password - Detected password
 * @param {() => void} [params.onSaved]
 * @returns {Promise<boolean>} Resolves true if saved, false if dismissed
 */
export function showAutoSavePrompt({
  packageId = '',
  url = '',
  username = '',
  password = '',
  onSaved,
}) {
  return new Promise((resolve) => {
    const existing = document.getElementById('vaultguard-autosave-sheet');
    if (existing) existing.remove();

    const appName = getAppNameFromPackage(packageId);

    const overlay = document.createElement('div');
    overlay.id = 'vaultguard-autosave-sheet';
    overlay.className = 'autofill-sheet-overlay';

    overlay.innerHTML = `
      <div class="autofill-sheet-card autosave-card" role="dialog" aria-modal="true">
        <div class="autofill-sheet-handle"></div>

        <div class="autofill-sheet-header">
          <div class="autofill-brand-row">
            <div class="autofill-brand-icon icon-save">
              ${getIcon('key', { size: 18, color: '#ffffff' })}
            </div>
            <div class="autofill-brand-titles">
              <div class="autofill-brand-name">Save Password to VaultGuard?</div>
              <div class="autofill-target-app">
                <span>${escapeHtml(appName)}</span>
                <span class="autofill-package-tag">${escapeHtml(packageId || url || 'App')}</span>
              </div>
            </div>
            <button type="button" class="btn-icon autosave-close-btn" title="Dismiss">
              ${getIcon('x', { size: 18 })}
            </button>
          </div>
        </div>

        <div class="autofill-sheet-body">
          <p class="autosave-description">
            VaultGuard detected a newly created account. Would you like to securely encrypt and store these credentials?
          </p>

          <div class="autosave-preview-box">
            <div class="autosave-row">
              <span class="autosave-label">Username / Email:</span>
              <span class="autosave-value font-mono">${escapeHtml(username)}</span>
            </div>
            <div class="autosave-row">
              <span class="autosave-label">Password:</span>
              <span class="autosave-value font-mono">
                <span class="pw-masked">••••••••••••</span>
                <button type="button" class="btn-icon toggle-autosave-pw" title="Show password" style="width: 24px; height: 24px;">
                  ${getIcon('eye', { size: 14 })}
                </button>
              </span>
            </div>
          </div>
        </div>

        <div class="autosave-actions-row">
          <button type="button" class="btn btn-secondary autosave-dismiss-btn">Not Now</button>
          <button type="button" class="btn btn-primary autosave-confirm-btn">
            ${getIcon('check', { size: 16 })} Save Credential
          </button>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);

    let isPwVisible = false;
    const pwMaskedEl = overlay.querySelector('.pw-masked');
    const togglePwBtn = overlay.querySelector('.toggle-autosave-pw');

    togglePwBtn.addEventListener('click', () => {
      isPwVisible = !isPwVisible;
      pwMaskedEl.textContent = isPwVisible ? password : '••••••••••••';
      togglePwBtn.innerHTML = getIcon(isPwVisible ? 'eyeOff' : 'eye', { size: 14 });
    });

    const dismissPrompt = () => {
      overlay.classList.add('closing');
      setTimeout(() => {
        overlay.remove();
        resolve(false);
      }, 200);
    };

    overlay.querySelector('.autosave-close-btn').addEventListener('click', dismissPrompt);
    overlay.querySelector('.autosave-dismiss-btn').addEventListener('click', dismissPrompt);
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) dismissPrompt();
    });

    overlay.querySelector('.autosave-confirm-btn').addEventListener('click', async () => {
      try {
        const vek = getActiveVEK();
        const saved = await autoSaveCredential({
          packageId,
          url,
          username,
          password,
          vek,
        });

        showToast(`Saved credentials for ${saved.title} to vault!`, 'success');
        if (onSaved) onSaved(saved);

        overlay.classList.add('closing');
        setTimeout(() => {
          overlay.remove();
          resolve(true);
        }, 200);
      } catch (err) {
        showToast(err.message || 'Failed to auto-save credential', 'error');
      }
    });
  });
}

function escapeHtml(s) {
  const div = document.createElement('div');
  div.textContent = s;
  return div.innerHTML;
}
