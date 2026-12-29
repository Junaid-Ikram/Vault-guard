/**
 * VaultGuard — Modal & Re-Authentication Dialog Manager (modal.js)
 * 
 * 100% custom UI dialogs — zero native browser prompt() or alert() calls.
 */

import { getIcon } from './icons.js';
import { reauthenticate } from '../services/re-auth.js';
import { renderStrengthMeter } from './strength-meter.js';
import { showToast } from './toast.js';
import { CATEGORY_PALETTE, CATEGORY_ICONS } from '../services/category.js';
import { copySensitiveText } from '../services/clipboard.js';
import { downloadTextFile } from '../services/backup.js';

/**
 * Shows a confirmation modal dialog.
 * 
 * @param {object} options
 * @param {string} options.title
 * @param {string} options.message
 * @param {string} [options.confirmText='Confirm']
 * @param {string} [options.cancelText='Cancel']
 * @param {boolean} [options.isDanger=false]
 * @returns {Promise<boolean>}
 */
export function showConfirmModal(options) {
  const {
    title,
    message,
    confirmText = 'Confirm',
    cancelText = 'Cancel',
    isDanger = false,
  } = options;

  return new Promise((resolve) => {
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';

    overlay.innerHTML = `
      <div class="modal-dialog" role="dialog" aria-modal="true">
        <h3 style="margin-bottom: var(--space-2);">${title}</h3>
        <p style="margin-bottom: var(--space-6); color: var(--text-secondary); line-height: var(--leading-normal);">${message}</p>
        <div style="display: flex; gap: var(--space-3); justify-content: flex-end;">
          <button type="button" class="btn btn-secondary cancel-btn">${cancelText}</button>
          <button type="button" class="btn ${isDanger ? 'btn-danger' : 'btn-primary'} confirm-btn">${confirmText}</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);

    const cleanup = (result) => {
      document.removeEventListener('keydown', handleKey);
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      resolve(result);
    };

    const handleKey = (e) => {
      if (e.key === 'Escape') cleanup(false);
    };
    document.addEventListener('keydown', handleKey);

    overlay.querySelector('.cancel-btn').addEventListener('click', () => cleanup(false));
    overlay.querySelector('.confirm-btn').addEventListener('click', () => cleanup(true));
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) cleanup(false);
    });
  });
}

/**
 * Shows the master password re-authentication modal before sensitive operations.
 * 
 * @param {string} [actionDescription='perform this sensitive action']
 * @returns {Promise<boolean>} Resolves true on successful password verification, false if cancelled
 */
export function showReauthModal(actionDescription = 'proceed') {
  return new Promise((resolve) => {
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';

    overlay.innerHTML = `
      <div class="modal-dialog" role="dialog" aria-modal="true">
        <div style="display: flex; align-items: center; gap: var(--space-3); margin-bottom: var(--space-2);">
          <div style="color: var(--accent-primary); display: flex;">${getIcon('lock', { size: 24 })}</div>
          <h3>Confirm Master Password</h3>
        </div>
        <p style="font-size: var(--font-sm); color: var(--text-secondary); margin-bottom: var(--space-4);">
          Please verify your master password to ${actionDescription}.
        </p>

        <form class="reauth-form" style="display: flex; flex-direction: column; gap: var(--space-3);">
          <div style="position: relative; display: flex; align-items: center;">
            <input type="password" class="reauth-input" placeholder="Enter master password" autocomplete="current-password" autofocus required />
            <button type="button" class="btn-icon toggle-visibility-btn" style="position: absolute; right: 4px;" title="Show/hide password">
              ${getIcon('eye', { size: 18 })}
            </button>
          </div>
          <div class="reauth-error" style="color: var(--color-danger); font-size: var(--font-xs); min-height: 18px;"></div>
          
          <div style="display: flex; gap: var(--space-3); justify-content: flex-end; margin-top: var(--space-2);">
            <button type="button" class="btn btn-secondary cancel-btn">Cancel</button>
            <button type="submit" class="btn btn-primary submit-btn">Verify</button>
          </div>
        </form>
      </div>
    `;

    document.body.appendChild(overlay);

    const input = overlay.querySelector('.reauth-input');
    const errorEl = overlay.querySelector('.reauth-error');
    const form = overlay.querySelector('.reauth-form');
    const toggleBtn = overlay.querySelector('.toggle-visibility-btn');
    const dialog = overlay.querySelector('.modal-dialog');

    input.focus();

    let isVisible = false;
    toggleBtn.addEventListener('click', () => {
      isVisible = !isVisible;
      input.type = isVisible ? 'text' : 'password';
      toggleBtn.innerHTML = getIcon(isVisible ? 'eyeOff' : 'eye', { size: 18 });
    });

    const cleanup = (result) => {
      document.removeEventListener('keydown', handleKey);
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      resolve(result);
    };

    const handleKey = (e) => {
      if (e.key === 'Escape') cleanup(false);
    };
    document.addEventListener('keydown', handleKey);

    overlay.querySelector('.cancel-btn').addEventListener('click', () => cleanup(false));
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) cleanup(false);
    });

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const password = input.value;
      if (!password) return;

      errorEl.textContent = '';
      const submitBtn = overlay.querySelector('.submit-btn');
      submitBtn.disabled = true;
      submitBtn.textContent = 'Verifying...';

      try {
        await reauthenticate(password);
        cleanup(true);
      } catch (err) {
        dialog.classList.remove('animate-shake');
        void dialog.offsetWidth; // force reflow
        dialog.classList.add('animate-shake');
        errorEl.textContent = 'Incorrect master password';
        input.value = '';
        input.focus();
        submitBtn.disabled = false;
        submitBtn.textContent = 'Verify';
      }
    });
  });
}

/**
 * Custom Modal for Changing the Master Password with live strength meter.
 * @returns {Promise<string|null>} Resolves new password or null if cancelled
 */
export function showChangePasswordModal() {
  return new Promise((resolve) => {
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';

    overlay.innerHTML = `
      <div class="modal-dialog" role="dialog" aria-modal="true">
        <div style="display: flex; align-items: center; gap: var(--space-3); margin-bottom: var(--space-2);">
          <div style="color: var(--accent-primary); display: flex;">${getIcon('key', { size: 24 })}</div>
          <h3>Change Master Password</h3>
        </div>
        <p style="font-size: var(--font-sm); color: var(--text-secondary); margin-bottom: var(--space-4);">
          Enter a new master password. This will re-wrap your vault encryption key.
        </p>

        <form class="change-pw-form" style="display: flex; flex-direction: column; gap: var(--space-3);">
          <div>
            <label style="font-size: var(--font-xs); font-weight: var(--weight-semibold); color: var(--text-secondary); text-transform: uppercase; margin-bottom: 4px; display: block;">
              New Master Password
            </label>
            <div style="position: relative; display: flex; align-items: center;">
              <input type="password" class="new-pw-input" placeholder="Min. 8 characters" autocomplete="new-password" required autofocus />
              <button type="button" class="btn-icon toggle-new-pw" style="position: absolute; right: 4px;" title="Show/hide">
                ${getIcon('eye', { size: 18 })}
              </button>
            </div>
            <div class="new-pw-strength" style="margin-top: 4px;"></div>
          </div>

          <div>
            <label style="font-size: var(--font-xs); font-weight: var(--weight-semibold); color: var(--text-secondary); text-transform: uppercase; margin-bottom: 4px; display: block;">
              Confirm New Password
            </label>
            <div style="position: relative; display: flex; align-items: center;">
              <input type="password" class="confirm-new-pw-input" placeholder="Repeat new password" autocomplete="new-password" required />
              <button type="button" class="btn-icon toggle-confirm-pw" style="position: absolute; right: 4px;" title="Show/hide">
                ${getIcon('eye', { size: 18 })}
              </button>
            </div>
          </div>

          <div class="change-pw-error" style="color: var(--color-danger); font-size: var(--font-xs); min-height: 18px;"></div>

          <div style="display: flex; gap: var(--space-3); justify-content: flex-end; margin-top: var(--space-2);">
            <button type="button" class="btn btn-secondary cancel-btn">Cancel</button>
            <button type="submit" class="btn btn-primary submit-btn">Update Password</button>
          </div>
        </form>
      </div>
    `;

    document.body.appendChild(overlay);

    const newPwInput = overlay.querySelector('.new-pw-input');
    const confirmInput = overlay.querySelector('.confirm-new-pw-input');
    const strengthTarget = overlay.querySelector('.new-pw-strength');
    const errorEl = overlay.querySelector('.change-pw-error');
    const form = overlay.querySelector('.change-pw-form');
    const toggle1 = overlay.querySelector('.toggle-new-pw');
    const toggle2 = overlay.querySelector('.toggle-confirm-pw');

    newPwInput.focus();

    let v1 = false;
    toggle1.addEventListener('click', () => {
      v1 = !v1;
      newPwInput.type = v1 ? 'text' : 'password';
      toggle1.innerHTML = getIcon(v1 ? 'eyeOff' : 'eye', { size: 18 });
    });

    let v2 = false;
    toggle2.addEventListener('click', () => {
      v2 = !v2;
      confirmInput.type = v2 ? 'text' : 'password';
      toggle2.innerHTML = getIcon(v2 ? 'eyeOff' : 'eye', { size: 18 });
    });

    newPwInput.addEventListener('input', () => {
      renderStrengthMeter(strengthTarget, newPwInput.value);
    });

    const cleanup = (result) => {
      document.removeEventListener('keydown', handleKey);
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      resolve(result);
    };

    const handleKey = (e) => {
      if (e.key === 'Escape') cleanup(null);
    };
    document.addEventListener('keydown', handleKey);

    overlay.querySelector('.cancel-btn').addEventListener('click', () => cleanup(null));
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) cleanup(null);
    });

    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const pw = newPwInput.value;
      const confirm = confirmInput.value;

      if (pw.length < 8) {
        errorEl.textContent = 'Password must be at least 8 characters';
        return;
      }
      if (pw !== confirm) {
        errorEl.textContent = 'Passwords do not match';
        return;
      }

      cleanup(pw);
    });
  });
}

/**
 * Custom Modal for displaying a newly regenerated or viewed recovery key.
 * @param {string} recoveryKey 
 * @returns {Promise<void>}
 */
export function showRecoveryKeyModal(recoveryKey) {
  return new Promise((resolve) => {
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';

    overlay.innerHTML = `
      <div class="modal-dialog" role="dialog" aria-modal="true" style="text-align: center;">
        <div style="color: var(--accent-primary); margin-bottom: var(--space-2); display: flex; justify-content: center;">
          ${getIcon('key', { size: 40 })}
        </div>
        <h3 style="margin-bottom: var(--space-1);">Your Recovery Key</h3>
        <p style="font-size: var(--font-xs); color: var(--text-secondary); margin-bottom: var(--space-4);">
          Store this key safely offline. It is the only way to recover your vault if you forget your master password.
        </p>

        <div class="recovery-key-box" data-selectable="true" style="margin-bottom: var(--space-4);">
          ${recoveryKey}
        </div>

        <div style="display: flex; gap: var(--space-3); margin-bottom: var(--space-4);">
          <button type="button" class="btn btn-secondary copy-btn" style="flex: 1;">
            ${getIcon('copy', { size: 16 })} Copy Key
          </button>
          <button type="button" class="btn btn-secondary download-btn" style="flex: 1;">
            ${getIcon('download', { size: 16 })} Download .txt
          </button>
        </div>

        <button type="button" class="btn btn-primary close-btn" style="width: 100%;">
          I Have Safely Stored It
        </button>
      </div>
    `;

    document.body.appendChild(overlay);

    const cleanup = () => {
      document.removeEventListener('keydown', handleKey);
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      resolve();
    };

    const handleKey = (e) => {
      if (e.key === 'Escape') cleanup();
    };
    document.addEventListener('keydown', handleKey);

    overlay.querySelector('.copy-btn').addEventListener('click', async () => {
      const res = await copySensitiveText(recoveryKey);
      if (res && res.clearSeconds > 0) {
        showToast(`Recovery key copied (auto-clears in ${res.clearSeconds}s)`, 'success');
      } else {
        showToast('Recovery key copied to clipboard', 'success');
      }
    });

    overlay.querySelector('.download-btn').addEventListener('click', async () => {
      const content = `VAULTGUARD RECOVERY KEY\n====================\n\nKey: ${recoveryKey}\nGenerated: ${new Date().toISOString()}\n\nIMPORTANT: Keep this file secure and offline.`;
      const filename = `vaultguard-recovery-key-${new Date().toISOString().slice(0, 10)}.txt`;
      try {
        const res = await downloadTextFile(filename, content, 'VaultGuard Recovery Key');
        if (!res?.cancelled) {
          showToast('Recovery key file saved', 'success');
        }
      } catch (err) {
        showToast('Could not save recovery key file', 'error');
      }
    });

    overlay.querySelector('.close-btn').addEventListener('click', cleanup);
  });
}

/**
 * Custom Password Prompt Modal (used for Backup encryption / decryption).
 * @param {object} options
 * @param {string} options.title
 * @param {string} options.subtitle
 * @param {string} [options.placeholder='Password']
 * @param {string} [options.confirmText='Confirm']
 * @returns {Promise<string|null>}
 */
export function showPasswordPromptModal(options) {
  const {
    title,
    subtitle = options.message || '',
    placeholder = 'Password',
    confirmText = 'Confirm',
    inputType = options.inputType || 'password',
  } = options;

  return new Promise((resolve) => {
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';

    overlay.innerHTML = `
      <div class="modal-dialog" role="dialog" aria-modal="true">
        <div style="display: flex; align-items: center; gap: var(--space-3); margin-bottom: var(--space-2);">
          <div style="color: var(--accent-primary); display: flex;">${getIcon('lock', { size: 24 })}</div>
          <h3>${title}</h3>
        </div>
        ${subtitle ? `
        <p style="font-size: var(--font-sm); color: var(--text-secondary); margin-bottom: var(--space-4);">
          ${subtitle}
        </p>` : ''}

        <form class="prompt-form" style="display: flex; flex-direction: column; gap: var(--space-3);">
          <div style="position: relative; display: flex; align-items: center;">
            <input type="${inputType}" class="prompt-input" placeholder="${placeholder}" value="${options.defaultValue || ''}" autofocus required />
            <button type="button" class="btn-icon toggle-visibility-btn" style="position: absolute; right: 4px;" title="Show/hide password">
              ${getIcon('eye', { size: 18 })}
            </button>
          </div>
          <div class="prompt-error" style="color: var(--color-danger); font-size: var(--font-xs); min-height: 18px;"></div>
          
          <div style="display: flex; gap: var(--space-3); justify-content: flex-end; margin-top: var(--space-2);">
            <button type="button" class="btn btn-secondary cancel-btn">Cancel</button>
            <button type="submit" class="btn btn-primary submit-btn">${confirmText}</button>
          </div>
        </form>
      </div>
    `;

    document.body.appendChild(overlay);

    const input = overlay.querySelector('.prompt-input');
    const form = overlay.querySelector('.prompt-form');
    const toggleBtn = overlay.querySelector('.toggle-visibility-btn');

    input.focus();

    let isVisible = inputType !== 'password';
    toggleBtn.addEventListener('click', () => {
      isVisible = !isVisible;
      input.type = isVisible ? 'text' : 'password';
      toggleBtn.innerHTML = getIcon(isVisible ? 'eyeOff' : 'eye', { size: 18 });
    });

    const cleanup = (result) => {
      document.removeEventListener('keydown', handleKey);
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      resolve(result);
    };

    const handleKey = (e) => {
      if (e.key === 'Escape') cleanup(null);
    };
    document.addEventListener('keydown', handleKey);

    overlay.querySelector('.cancel-btn').addEventListener('click', () => cleanup(null));
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) cleanup(null);
    });

    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const val = input.value;
      if (val) cleanup(val);
    });
  });
}

/**
 * Custom Text Input Modal.
 * @param {object} options
 * @returns {Promise<string|null>}
 */
export function showTextInputModal(options) {
  const {
    title,
    subtitle,
    placeholder = 'https://...',
    confirmText = 'Import',
  } = options;

  return new Promise((resolve) => {
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';

    overlay.innerHTML = `
      <div class="modal-dialog" role="dialog" aria-modal="true">
        <h3 style="margin-bottom: var(--space-2);">${title}</h3>
        <p style="font-size: var(--font-sm); color: var(--text-secondary); margin-bottom: var(--space-4);">
          ${subtitle}
        </p>

        <form class="text-prompt-form" style="display: flex; flex-direction: column; gap: var(--space-3);">
          <input type="text" class="text-prompt-input" placeholder="${placeholder}" autofocus required />
          
          <div style="display: flex; gap: var(--space-3); justify-content: flex-end; margin-top: var(--space-2);">
            <button type="button" class="btn btn-secondary cancel-btn">Cancel</button>
            <button type="submit" class="btn btn-primary submit-btn">${confirmText}</button>
          </div>
        </form>
      </div>
    `;

    document.body.appendChild(overlay);

    const input = overlay.querySelector('.text-prompt-input');
    const form = overlay.querySelector('.text-prompt-form');
    input.focus();

    const cleanup = (result) => {
      document.removeEventListener('keydown', handleKey);
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      resolve(result);
    };

    const handleKey = (e) => {
      if (e.key === 'Escape') cleanup(null);
    };
    document.addEventListener('keydown', handleKey);

    overlay.querySelector('.cancel-btn').addEventListener('click', () => cleanup(null));
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) cleanup(null);
    });

    form.addEventListener('submit', (e) => {
      e.preventDefault();
      cleanup(input.value.trim());
    });
  });
}

/**
 * Shows a custom category creation or editing modal with live preview, color swatches, and icon picker.
 * 
 * @param {object} [options]
 * @param {object} [options.category] - Existing category to edit, or null for new
 * @returns {Promise<{ name: string, color: string, icon: string }|null>}
 */
export function showCategoryModal(options = {}) {
  const existing = options.category;
  const isEdit = Boolean(existing && existing.id);

  let selectedColor = existing?.color || CATEGORY_PALETTE[0];
  let selectedIcon = existing?.icon || 'tag';

  return new Promise((resolve) => {
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';

    overlay.innerHTML = `
      <div class="modal-dialog category-modal-dialog" role="dialog" aria-modal="true" style="max-width: 440px; width: 100%;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: var(--space-3);">
          <h3 style="font-size: var(--font-lg); font-weight: var(--weight-bold);">${isEdit ? 'Edit Category' : 'Create New Category'}</h3>
          <button type="button" class="btn-icon close-modal-btn" title="Close">${getIcon('x', { size: 18 })}</button>
        </div>

        <!-- Live Preview -->
        <div class="category-modal-preview-box" style="display: flex; flex-direction: column; align-items: center; justify-content: center; padding: var(--space-4); background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: var(--radius-md); margin-bottom: var(--space-4);">
          <div style="font-size: var(--font-xs); color: var(--text-tertiary); margin-bottom: var(--space-2); text-transform: uppercase; letter-spacing: 0.05em; font-weight: var(--weight-semibold);">Live Badge Preview</div>
          <div class="preview-badge-container">
            <span class="category-badge-sample" style="display: inline-flex; align-items: center; gap: 6px; font-size: var(--font-sm); font-weight: var(--weight-medium); padding: 6px 14px; border-radius: var(--radius-full); transition: all 0.2s ease;">
              <span class="preview-icon-wrap" style="display: flex;"></span>
              <span class="preview-name-text"></span>
            </span>
          </div>
        </div>

        <form class="category-form" style="display: flex; flex-direction: column; gap: var(--space-4);">
          <div>
            <label class="field-label" style="font-size: var(--font-xs); text-transform: uppercase; font-weight: var(--weight-semibold); color: var(--text-secondary);">Category Name</label>
            <input type="text" class="category-name-input" placeholder="e.g. Crypto, Gaming, Travel, Taxes" value="${escapeModalHtml(existing?.name || '')}" required maxlength="30" autofocus style="width: 100%;" />
          </div>

          <div>
            <label class="field-label" style="font-size: var(--font-xs); text-transform: uppercase; font-weight: var(--weight-semibold); color: var(--text-secondary); margin-bottom: var(--space-2);">Badge Color</label>
            <div class="color-swatches-grid" style="display: grid; grid-template-columns: repeat(8, 1fr); gap: 8px;">
              ${CATEGORY_PALETTE.map((c) => `
                <button type="button" class="color-swatch-btn ${c === selectedColor ? 'active' : ''}" data-color="${c}" style="background-color: ${c};" title="${c}"></button>
              `).join('')}
            </div>
          </div>

          <div>
            <label class="field-label" style="font-size: var(--font-xs); text-transform: uppercase; font-weight: var(--weight-semibold); color: var(--text-secondary); margin-bottom: var(--space-2);">Icon</label>
            <div class="icon-swatches-grid" style="display: grid; grid-template-columns: repeat(8, 1fr); gap: 6px; max-height: 140px; overflow-y: auto; padding: 4px; border: 1px solid var(--border-subtle); border-radius: var(--radius-md); background: var(--bg-surface);">
              ${CATEGORY_ICONS.map((ic) => `
                <button type="button" class="icon-swatch-btn ${ic === selectedIcon ? 'active' : ''}" data-icon="${ic}" title="${ic}">
                  ${getIcon(ic, { size: 18 })}
                </button>
              `).join('')}
            </div>
          </div>

          <div style="display: flex; gap: var(--space-3); justify-content: flex-end; margin-top: var(--space-2);">
            <button type="button" class="btn btn-secondary cancel-btn">Cancel</button>
            <button type="submit" class="btn btn-primary submit-btn">${isEdit ? 'Save Changes' : 'Create Category'}</button>
          </div>
        </form>
      </div>
    `;

    document.body.appendChild(overlay);

    const nameInput = overlay.querySelector('.category-name-input');
    const badgeSample = overlay.querySelector('.category-badge-sample');
    const previewIconWrap = overlay.querySelector('.preview-icon-wrap');
    const previewNameText = overlay.querySelector('.preview-name-text');
    const form = overlay.querySelector('.category-form');

    function updatePreview() {
      const name = nameInput.value.trim() || 'Category Name';
      previewNameText.textContent = name;
      previewIconWrap.innerHTML = getIcon(selectedIcon, { size: 16 });
      badgeSample.style.backgroundColor = `${selectedColor}22`;
      badgeSample.style.color = selectedColor;
      badgeSample.style.border = `1px solid ${selectedColor}55`;
    }

    updatePreview();

    nameInput.addEventListener('input', updatePreview);

    overlay.querySelectorAll('.color-swatch-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        selectedColor = btn.dataset.color;
        overlay.querySelectorAll('.color-swatch-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        updatePreview();
      });
    });

    overlay.querySelectorAll('.icon-swatch-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        selectedIcon = btn.dataset.icon;
        overlay.querySelectorAll('.icon-swatch-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        updatePreview();
      });
    });

    const cleanup = (result) => {
      document.removeEventListener('keydown', handleKey);
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      resolve(result);
    };

    const handleKey = (e) => {
      if (e.key === 'Escape') cleanup(null);
    };
    document.addEventListener('keydown', handleKey);

    overlay.querySelector('.cancel-btn').addEventListener('click', () => cleanup(null));
    overlay.querySelector('.close-modal-btn').addEventListener('click', () => cleanup(null));
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) cleanup(null);
    });

    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const val = nameInput.value.trim();
      if (!val) {
        showToast('Please enter a category name', 'error');
        return;
      }
      cleanup({
        name: val,
        color: selectedColor,
        icon: selectedIcon,
      });
    });
  });
}

function escapeModalHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

/**
 * Shows the critical Master Password Uninstall & Deletion Restriction Modal.
 * 
 * Enforces:
 * 1. Severe permanent data destruction warning.
 * 2. Mandatory Master Password verification before deletion can proceed.
 * 3. Prompts user to download an encrypted backup file first.
 * 4. Blocks uninstallation if password is incorrect.
 * 
 * @param {object} [options]
 * @param {() => Promise<void>} [options.onExportBackup] - Callback to trigger encrypted backup export
 * @returns {Promise<{ authorized: boolean, password?: string }>}
 */
export function showUninstallGuardModal(options = {}) {
  const { onExportBackup } = options;

  return new Promise((resolve) => {
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay uninstall-guard-overlay';

    overlay.innerHTML = `
      <div class="modal-dialog uninstall-guard-dialog" role="dialog" aria-modal="true" style="max-width: 480px; width: 100%;">
        <div style="display: flex; align-items: flex-start; gap: var(--space-3); margin-bottom: var(--space-3);">
          <div style="width: 44px; height: 44px; border-radius: 12px; background: rgba(239, 68, 68, 0.15); color: var(--color-danger); display: flex; align-items: center; justify-content: center; flex-shrink: 0;">
            ${getIcon('alertTriangle', { size: 24, color: 'var(--color-danger)' })}
          </div>
          <div>
            <h3 style="color: var(--color-danger); font-size: var(--font-lg); font-weight: var(--weight-bold); line-height: 1.2;">
              Warning: Permanent App & Password Deletion
            </h3>
            <div style="font-size: var(--font-xs); color: var(--text-tertiary); margin-top: 2px;">
              Master Password authorization is required to uninstall or wipe this application.
            </div>
          </div>
        </div>

        <!-- High Visibility Warning Box -->
        <div class="uninstall-warning-box" style="background: rgba(239, 68, 68, 0.08); border: 1px solid rgba(239, 68, 68, 0.25); border-radius: var(--radius-md); padding: var(--space-3); margin-bottom: var(--space-4);">
          <div style="font-weight: 700; font-size: var(--font-xs); color: var(--color-danger); margin-bottom: 4px; display: flex; align-items: center; gap: 6px;">
            ${getIcon('shieldAlert', { size: 14, color: 'var(--color-danger)' })}
            YOUR PASSWORDS WILL BE DELETED PERMANENTLY
          </div>
          <p style="font-size: 11.5px; color: var(--text-secondary); line-height: 1.45; margin-bottom: 6px;">
            Uninstalling VaultGuard removes all local encrypted vaults from this device. Because VaultGuard uses <strong>zero-knowledge offline encryption</strong> with NO central servers, deleted data <strong>CANNOT be recovered</strong> once removed.
          </p>
          <div style="font-size: 11px; color: var(--text-tertiary);">
            Please download an encrypted backup first if you want to keep your passwords.
          </div>
        </div>

        <!-- Backup Action Button -->
        ${onExportBackup ? `
          <div style="margin-bottom: var(--space-4);">
            <button type="button" class="btn btn-secondary export-backup-first-btn" style="width: 100%; display: flex; align-items: center; justify-content: center; gap: 8px; font-weight: 600; border-color: var(--accent-primary); color: var(--accent-primary);">
              ${getIcon('download', { size: 16, color: 'var(--accent-primary)' })}
              Export Encrypted Backup First (Recommended)
            </button>
          </div>
        ` : ''}

        <!-- Master Password Authorization Form -->
        <form class="uninstall-auth-form" style="display: flex; flex-direction: column; gap: var(--space-3);">
          <div>
            <label class="field-label" style="font-size: var(--font-xs); font-weight: 600; display: flex; justify-content: space-between;">
              <span>Enter Master Password to authorize deletion:</span>
            </label>
            <div style="position: relative; display: flex; align-items: center;">
              <input 
                type="password" 
                class="uninstall-pw-input" 
                placeholder="Enter your Master Password" 
                required 
                autocomplete="current-password"
                style="width: 100%; padding-right: 44px;" 
              />
              <button type="button" class="btn-icon toggle-pw-btn" style="position: absolute; right: 2px; width: 40px; height: 40px;" title="Show/hide password">
                ${getIcon('eye', { size: 18 })}
              </button>
            </div>
            <div class="uninstall-error-msg" style="color: var(--color-danger); font-size: var(--font-xs); margin-top: 4px; min-height: 18px; font-weight: 500;"></div>
          </div>

          <div style="display: flex; gap: var(--space-3); margin-top: var(--space-2);">
            <button type="button" class="btn btn-secondary cancel-uninstall-btn" style="flex: 1;">
              Keep Vault Safe
            </button>
            <button type="submit" class="btn btn-danger confirm-uninstall-btn" style="flex: 1; background: var(--color-danger); color: #ffffff;">
              Authorize Deletion
            </button>
          </div>
        </form>
      </div>
    `;

    document.body.appendChild(overlay);

    const dialog = overlay.querySelector('.modal-dialog');
    const form = overlay.querySelector('.uninstall-auth-form');
    const pwInput = overlay.querySelector('.uninstall-pw-input');
    const toggleBtn = overlay.querySelector('.toggle-pw-btn');
    const errorMsg = overlay.querySelector('.uninstall-error-msg');
    const submitBtn = overlay.querySelector('.confirm-uninstall-btn');
    const cancelBtn = overlay.querySelector('.cancel-uninstall-btn');
    const backupBtn = overlay.querySelector('.export-backup-first-btn');

    let isVisible = false;
    toggleBtn.addEventListener('click', () => {
      isVisible = !isVisible;
      pwInput.type = isVisible ? 'text' : 'password';
      toggleBtn.innerHTML = getIcon(isVisible ? 'eyeOff' : 'eye', { size: 18 });
    });

    if (backupBtn && onExportBackup) {
      backupBtn.addEventListener('click', async () => {
        try {
          await onExportBackup();
        } catch (e) {
          // Handled in callback
        }
      });
    }

    const cleanup = (result) => {
      document.removeEventListener('keydown', handleKey);
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      resolve(result);
    };

    const handleKey = (e) => {
      if (e.key === 'Escape') cleanup({ authorized: false });
    };
    document.addEventListener('keydown', handleKey);

    cancelBtn.addEventListener('click', () => cleanup({ authorized: false }));
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) cleanup({ authorized: false });
    });

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const password = pwInput.value;
      if (!password) return;

      errorMsg.textContent = '';
      submitBtn.disabled = true;
      submitBtn.textContent = 'Verifying Authorization...';

      try {
        await reauthenticate(password);
        cleanup({ authorized: true, password });
      } catch (err) {
        dialog.classList.remove('animate-shake');
        void dialog.offsetWidth; // trigger reflow
        dialog.classList.add('animate-shake');
        errorMsg.textContent = 'Incorrect Master Password — Uninstallation blocked';
        pwInput.value = '';
        pwInput.focus();
        submitBtn.disabled = false;
        submitBtn.textContent = 'Authorize Deletion';
      }
    });

    setTimeout(() => pwInput.focus(), 60);
  });
}

/**
 * Shows an import backup modal with native file picker & paste fallback.
 * Works seamlessly on Android WebViews and desktop browsers.
 * 
 * @returns {Promise<{ fileContent: string, backupPassword: string }|null>}
 */
export function showImportBackupModal() {
  return new Promise((resolve) => {
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';

    overlay.innerHTML = `
      <div class="modal-dialog import-backup-dialog" role="dialog" aria-modal="true" style="max-width: 440px; width: 100%;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: var(--space-3);">
          <div style="display: flex; align-items: center; gap: 8px;">
            <div style="color: var(--accent-primary); display: flex;">
              ${getIcon('uploadCloud', { size: 22 })}
            </div>
            <h3 style="font-size: var(--font-lg); font-weight: var(--weight-bold); margin: 0;">Import Vault Backup</h3>
          </div>
          <button type="button" class="btn-icon close-modal-btn" title="Close">${getIcon('x', { size: 18 })}</button>
        </div>

        <p style="font-size: var(--font-xs); color: var(--text-secondary); margin-bottom: var(--space-4); line-height: var(--leading-normal);">
          Restore credentials and categories from an encrypted <code>.json</code> backup file.
        </p>

        <!-- Method Tabs: File vs Paste -->
        <div style="display: flex; gap: var(--space-2); margin-bottom: var(--space-4); background: var(--bg-surface-raised, rgba(128,128,128,0.08)); padding: 4px; border-radius: var(--radius-md);">
          <button type="button" class="tab-btn active-tab import-tab-file" style="flex: 1; padding: 7px 12px; font-size: var(--font-xs); font-weight: var(--weight-semibold); border-radius: var(--radius-sm); border: none; cursor: pointer; background: var(--bg-surface); color: var(--text-primary); box-shadow: var(--shadow-sm);">
            Select File
          </button>
          <button type="button" class="tab-btn import-tab-paste" style="flex: 1; padding: 7px 12px; font-size: var(--font-xs); font-weight: var(--weight-semibold); border-radius: var(--radius-sm); border: none; cursor: pointer; background: transparent; color: var(--text-secondary);">
            Paste JSON
          </button>
        </div>

        <form class="import-backup-form" style="display: flex; flex-direction: column; gap: var(--space-4);">
          <!-- Hidden real file input -->
          <input type="file" class="hidden-file-input" accept=".json,application/json" style="display: none;" />

          <!-- File Selection Pane -->
          <div class="file-selection-pane" style="display: flex; flex-direction: column; gap: var(--space-2);">
            <button type="button" class="btn btn-secondary pick-file-btn" style="width: 100%; height: 46px; display: flex; align-items: center; justify-content: center; gap: 8px;">
              ${getIcon('fileText', { size: 18 })}
              <span class="file-btn-text">Choose .json Backup File</span>
            </button>
            <div class="selected-file-info" style="display: none; font-size: var(--font-xs); color: var(--color-success); align-items: center; gap: 6px; padding: 8px 12px; background: rgba(16, 185, 129, 0.08); border: 1px solid rgba(16, 185, 129, 0.2); border-radius: var(--radius-sm);">
              ${getIcon('check', { size: 15 })}
              <span class="file-name-label" style="word-break: break-all; font-weight: var(--weight-medium);"></span>
            </div>
          </div>

          <!-- Paste Pane -->
          <div class="paste-selection-pane" style="display: none; flex-direction: column; gap: var(--space-1);">
            <label style="font-size: var(--font-xs); text-transform: uppercase; font-weight: var(--weight-semibold); color: var(--text-secondary);">
              Backup JSON Content
            </label>
            <textarea class="backup-paste-input" placeholder='Paste backup content here (starts with {"format":"vaultguard-backup"...})' rows="4" style="width: 100%; font-family: monospace; font-size: var(--font-xs); padding: 8px; resize: vertical; border-radius: var(--radius-sm); border: 1px solid var(--border-subtle); background: var(--bg-surface); color: var(--text-primary);"></textarea>
          </div>

          <!-- Password Field -->
          <div>
            <label style="font-size: var(--font-xs); text-transform: uppercase; font-weight: var(--weight-semibold); color: var(--text-secondary); margin-bottom: var(--space-1); display: block;">
              Backup Decryption Password
            </label>
            <div style="position: relative; display: flex; align-items: center;">
              <input type="password" class="backup-pw-input" placeholder="Password used when creating backup" required autocomplete="current-password" style="width: 100%; padding-right: 42px;" />
              <button type="button" class="btn-icon toggle-pw-btn" style="position: absolute; right: 4px;" title="Show/hide password">
                ${getIcon('eye', { size: 18 })}
              </button>
            </div>
          </div>

          <div class="import-error-msg" style="color: var(--color-danger); font-size: var(--font-xs); min-height: 16px;"></div>

          <div style="display: flex; gap: var(--space-3); justify-content: flex-end; margin-top: var(--space-2);">
            <button type="button" class="btn btn-secondary cancel-btn">Cancel</button>
            <button type="submit" class="btn btn-primary submit-import-btn" style="min-width: 140px;">
              Decrypt & Import
            </button>
          </div>
        </form>
      </div>
    `;

    document.body.appendChild(overlay);

    const form = overlay.querySelector('.import-backup-form');
    const hiddenFileInput = overlay.querySelector('.hidden-file-input');
    const pickFileBtn = overlay.querySelector('.pick-file-btn');
    const fileBtnText = overlay.querySelector('.file-btn-text');
    const selectedFileInfo = overlay.querySelector('.selected-file-info');
    const fileNameLabel = overlay.querySelector('.file-name-label');
    const filePane = overlay.querySelector('.file-selection-pane');
    const pastePane = overlay.querySelector('.paste-selection-pane');
    const tabFile = overlay.querySelector('.import-tab-file');
    const tabPaste = overlay.querySelector('.import-tab-paste');
    const pasteInput = overlay.querySelector('.backup-paste-input');
    const pwInput = overlay.querySelector('.backup-pw-input');
    const toggleBtn = overlay.querySelector('.toggle-pw-btn');
    const errorMsg = overlay.querySelector('.import-error-msg');
    const cancelBtn = overlay.querySelector('.cancel-btn');
    const closeBtn = overlay.querySelector('.close-modal-btn');

    let isPasteMode = false;
    let selectedFile = null;
    let isVisible = false;

    toggleBtn.addEventListener('click', () => {
      isVisible = !isVisible;
      pwInput.type = isVisible ? 'text' : 'password';
      toggleBtn.innerHTML = getIcon(isVisible ? 'eyeOff' : 'eye', { size: 18 });
    });

    tabFile.addEventListener('click', () => {
      isPasteMode = false;
      tabFile.style.background = 'var(--bg-surface)';
      tabFile.style.color = 'var(--text-primary)';
      tabFile.style.boxShadow = 'var(--shadow-sm)';
      tabPaste.style.background = 'transparent';
      tabPaste.style.color = 'var(--text-secondary)';
      tabPaste.style.boxShadow = 'none';
      filePane.style.display = 'flex';
      pastePane.style.display = 'none';
    });

    tabPaste.addEventListener('click', () => {
      isPasteMode = true;
      tabPaste.style.background = 'var(--bg-surface)';
      tabPaste.style.color = 'var(--text-primary)';
      tabPaste.style.boxShadow = 'var(--shadow-sm)';
      tabFile.style.background = 'transparent';
      tabFile.style.color = 'var(--text-secondary)';
      tabFile.style.boxShadow = 'none';
      pastePane.style.display = 'flex';
      filePane.style.display = 'none';
      pasteInput.focus();
    });

    pickFileBtn.addEventListener('click', () => {
      hiddenFileInput.click();
    });

    hiddenFileInput.addEventListener('change', () => {
      const file = hiddenFileInput.files?.[0];
      if (file) {
        selectedFile = file;
        fileBtnText.textContent = 'Change Backup File';
        fileNameLabel.textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
        selectedFileInfo.style.display = 'flex';
        errorMsg.textContent = '';
        pwInput.focus();
      }
    });

    const cleanup = (result) => {
      document.removeEventListener('keydown', handleKey);
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      resolve(result);
    };

    const handleKey = (e) => {
      if (e.key === 'Escape') cleanup(null);
    };
    document.addEventListener('keydown', handleKey);

    cancelBtn.addEventListener('click', () => cleanup(null));
    closeBtn.addEventListener('click', () => cleanup(null));
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) cleanup(null);
    });

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const backupPassword = pwInput.value;
      if (!backupPassword) {
        errorMsg.textContent = 'Please enter the backup decryption password';
        return;
      }

      let fileContent = '';
      if (isPasteMode) {
        fileContent = pasteInput.value.trim();
        if (!fileContent) {
          errorMsg.textContent = 'Please paste the backup JSON content';
          return;
        }
      } else {
        if (!selectedFile) {
          errorMsg.textContent = 'Please choose a backup file first';
          return;
        }
        try {
          fileContent = await selectedFile.text();
        } catch (err) {
          errorMsg.textContent = `Could not read file: ${err.message}`;
          return;
        }
      }

      cleanup({ fileContent, backupPassword });
    });
  });
}

function escapeModalAttr(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/**
 * Displays a dedicated, proper AutoSave confirmation modal for newly captured credentials.
 * Shows App Name, editable Username/Email, Password (with eye toggle), and Category selector.
 * 
 * If user cancels: returns null, strictly NOT saved into the vault.
 * If user confirms: returns { id, title, username, password, category, packageId, domain }.
 * 
 * @param {object} options
 * @param {object} options.item - Captured pending autosave item
 * @returns {Promise<object|null>}
 */
export function showAutoSaveModal(options) {
  const item = options.item || {};
  const derivedAppName = item.title || item.appName || (item.domain || item.packageId || 'App Login');
  const defaultUsername = (item.username || '').trim();
  const defaultPassword = item.password || '';

  return new Promise((resolve) => {
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';

    overlay.innerHTML = `
      <div class="modal-dialog" role="dialog" aria-modal="true" style="max-width: 440px; width: 90%;">
        <div style="display: flex; align-items: center; gap: var(--space-3); margin-bottom: var(--space-2);">
          <div style="background: linear-gradient(135deg, var(--accent-primary), #ec4899); color: #fff; width: 42px; height: 42px; border-radius: var(--radius-md); display: flex; align-items: center; justify-content: center; flex-shrink: 0; box-shadow: 0 4px 12px rgba(99, 102, 241, 0.35);">
            ${getIcon('key', { size: 22, color: '#ffffff' })}
          </div>
          <div>
            <h3 style="margin: 0; font-size: var(--font-lg); font-weight: var(--weight-bold); color: var(--text-primary);">Save Password to Vault</h3>
            <p style="margin: 2px 0 0 0; font-size: var(--font-xs); color: var(--text-tertiary);">Auto-captured login for ${escapeModalAttr(derivedAppName)}</p>
          </div>
        </div>

        <p style="font-size: var(--font-sm); color: var(--text-secondary); margin-bottom: var(--space-4); line-height: 1.4;">
          VaultGuard captured login credentials. Review and save them securely into your encrypted vault.
        </p>

        <form class="autosave-form" style="display: flex; flex-direction: column; gap: var(--space-3);">
          <div>
            <label style="font-size: var(--font-xs); font-weight: var(--weight-semibold); color: var(--text-secondary); margin-bottom: 4px; display: block;">Application / Service</label>
            <input type="text" class="input autosave-title-input" value="${escapeModalAttr(derivedAppName)}" required style="width: 100%;" />
          </div>

          <div>
            <label style="font-size: var(--font-xs); font-weight: var(--weight-semibold); color: var(--text-secondary); margin-bottom: 4px; display: block;">Username or Email</label>
            <input type="text" class="input autosave-username-input" value="${escapeModalAttr(defaultUsername)}" placeholder="e.g. name@example.com" required style="width: 100%;" />
          </div>

          <div>
            <label style="font-size: var(--font-xs); font-weight: var(--weight-semibold); color: var(--text-secondary); margin-bottom: 4px; display: block;">Password</label>
            <div style="position: relative; display: flex; align-items: center;">
              <input type="password" class="input autosave-password-input" value="${escapeModalAttr(defaultPassword)}" required style="width: 100%; padding-right: 40px;" />
              <button type="button" class="btn-icon autosave-pw-toggle" style="position: absolute; right: 6px;" title="Show/hide password">
                ${getIcon('eye', { size: 18 })}
              </button>
            </div>
          </div>

          <div>
            <label style="font-size: var(--font-xs); font-weight: var(--weight-semibold); color: var(--text-secondary); margin-bottom: 4px; display: block;">Category</label>
            <select class="input autosave-category-select" style="width: 100%;">
              <option value="cat-social">Social</option>
              <option value="cat-personal" selected>Personal</option>
              <option value="cat-work">Work</option>
              <option value="cat-finance">Finance</option>
              <option value="cat-entertainment">Entertainment</option>
            </select>
          </div>

          <div class="autosave-error" style="color: var(--color-danger); font-size: var(--font-xs); min-height: 18px;"></div>

          <div style="display: flex; gap: var(--space-3); justify-content: flex-end; margin-top: var(--space-2);">
            <button type="button" class="btn btn-secondary autosave-cancel-btn">Cancel</button>
            <button type="submit" class="btn btn-primary autosave-submit-btn" style="background: linear-gradient(135deg, var(--accent-primary), #ec4899); border: none;">Save to Vault</button>
          </div>
        </form>
      </div>
    `;

    document.body.appendChild(overlay);

    const titleInput = overlay.querySelector('.autosave-title-input');
    const userInput = overlay.querySelector('.autosave-username-input');
    const pwInput = overlay.querySelector('.autosave-password-input');
    const catSelect = overlay.querySelector('.autosave-category-select');
    const form = overlay.querySelector('.autosave-form');
    const toggleBtn = overlay.querySelector('.autosave-pw-toggle');
    const cancelBtn = overlay.querySelector('.autosave-cancel-btn');
    const errorMsg = overlay.querySelector('.autosave-error');

    if (!defaultUsername) {
      userInput.focus();
    } else {
      titleInput.focus();
    }

    let isVisible = false;
    toggleBtn.addEventListener('click', () => {
      isVisible = !isVisible;
      pwInput.type = isVisible ? 'text' : 'password';
      toggleBtn.innerHTML = getIcon(isVisible ? 'eyeOff' : 'eye', { size: 18 });
    });

    const cleanup = (result) => {
      document.removeEventListener('keydown', handleKey);
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      resolve(result);
    };

    const handleKey = (e) => {
      if (e.key === 'Escape') {
        cleanup(null);
      }
    };
    document.addEventListener('keydown', handleKey);

    cancelBtn.addEventListener('click', () => {
      cleanup(null);
    });

    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const username = userInput.value.trim();
      const password = pwInput.value;
      const title = titleInput.value.trim() || derivedAppName;
      const category = catSelect.value;

      if (!username) {
        errorMsg.textContent = 'Username or email is required';
        userInput.focus();
        return;
      }
      if (!password) {
        errorMsg.textContent = 'Password is required';
        pwInput.focus();
        return;
      }

      cleanup({
        id: item.id,
        title,
        username,
        password,
        category,
        packageId: item.packageId || '',
        domain: item.domain || '',
      });
    });
  });
}



