/**
 * VaultGuard — Onboarding Screen (onboarding.js)
 * 
 * Professional 3-Step Guided Flow:
 * Step 1: Welcome & feature highlights (or restore backup)
 * Step 2: Create Master Password (with live interactive strength meter)
 * Step 3: Secure Recovery Key (formatted 256-bit key box, copy & download)
 */

import { getIcon } from '../components/icons.js';
import { createVault } from '../services/vault.js';
import { renderStrengthMeter } from '../components/strength-meter.js';
import { showToast } from '../components/toast.js';
import { importVaultBackup } from '../services/backup.js';
import { copySensitiveText } from '../services/clipboard.js';

/**
 * Renders the Onboarding Flow.
 * 
 * @param {HTMLElement} containerEl 
 * @param {(screenId: string) => void} navigate 
 */
export function renderOnboarding(containerEl, navigate) {
  let currentStep = 'welcome'; // 'welcome' | 'create_password' | 'recovery_key' | 'restore_backup'
  let generatedRecoveryKey = '';

  function render() {
    containerEl.innerHTML = '';
    const screen = document.createElement('div');
    screen.className = 'screen onboarding-screen';

    const card = document.createElement('div');
    card.className = 'onboarding-content-card';

    if (currentStep === 'welcome') {
      renderWelcomeStep(card);
    } else if (currentStep === 'create_password') {
      renderCreatePasswordStep(card);
    } else if (currentStep === 'recovery_key') {
      renderRecoveryKeyStep(card);
    } else if (currentStep === 'restore_backup') {
      renderRestoreBackupStep(card);
    }

    screen.appendChild(card);
    containerEl.appendChild(screen);
  }

  function renderStepper(activeStepIndex) {
    return `
      <div class="onboarding-stepper">
        <div class="stepper-dot ${activeStepIndex >= 1 ? (activeStepIndex === 1 ? 'active' : 'completed') : ''}"></div>
        <div class="stepper-dot ${activeStepIndex >= 2 ? (activeStepIndex === 2 ? 'active' : 'completed') : ''}"></div>
        <div class="stepper-dot ${activeStepIndex >= 3 ? (activeStepIndex === 3 ? 'active' : 'completed') : ''}"></div>
      </div>
    `;
  }

  function renderWelcomeStep(card) {
    card.innerHTML = `
      ${renderStepper(1)}

      <div class="onboarding-hero-logo">
        <img src="/logo.png" alt="VaultGuard" />
      </div>
      
      <h1 class="onboarding-title">VaultGuard</h1>
      <p class="onboarding-subtitle">
        Your personal password manager with one-tap autofill and automatic saving. Store, fill, and protect all your logins securely on your phone.
      </p>

      <div class="onboarding-features">
        <div class="feature-pill">
          <div class="feature-pill-icon">${getIcon('lock', { size: 18 })}</div>
          <div>
            <div style="font-weight: var(--weight-semibold); font-size: var(--font-sm);">Password Manager</div>
            <div style="font-size: var(--font-xs); color: var(--text-secondary);">Store all your logins, passwords, and private notes safely on your device</div>
          </div>
        </div>
        
        <div class="feature-pill">
          <div class="feature-pill-icon">${getIcon('sparkles', { size: 18 })}</div>
          <div>
            <div style="font-weight: var(--weight-semibold); font-size: var(--font-sm);">One-Tap Autofill</div>
            <div style="font-size: var(--font-xs); color: var(--text-secondary);">Instantly fill your usernames and passwords into apps and websites</div>
          </div>
        </div>
        
        <div class="feature-pill">
          <div class="feature-pill-icon">${getIcon('shieldCheck', { size: 18 })}</div>
          <div>
            <div style="font-weight: var(--weight-semibold); font-size: var(--font-sm);">Smart Auto-Save</div>
            <div style="font-size: var(--font-xs); color: var(--text-secondary);">Automatically detects and prompts to save new logins whenever you sign up</div>
          </div>
        </div>
      </div>

      <div class="onboarding-permission-tip">
        <div class="permission-tip-icon">${getIcon('settings', { size: 18 })}</div>
        <div class="permission-tip-content">
          <span class="permission-tip-title">Setup Permission Notice</span>
          <p class="permission-tip-desc">
            Autofill and auto-save will only work if you grant permission and set <strong>VaultGuard as your phone's default password manager</strong> in Settings.
          </p>
        </div>
      </div>

      <div class="onboarding-tos-section">
        <label class="tos-checkbox-label" id="tos-label">
          <input type="checkbox" class="tos-checkbox" id="tos-checkbox" />
          <span class="tos-checkmark">${getIcon('check', { size: 14 })}</span>
          <span class="tos-text">
            I agree to the <a href="#" class="tos-link" data-tos="terms">Terms of Service</a> and <a href="#" class="tos-link" data-tos="privacy">Privacy Policy</a>
          </span>
        </label>
        <div class="tos-error-msg" id="tos-error"></div>
      </div>

      <div style="width: 100%; display: flex; flex-direction: column; gap: var(--space-3); margin-top: var(--space-1);">
        <button type="button" class="btn btn-primary create-vault-btn" style="width: 100%; height: 50px; font-size: var(--font-md);">
          Create New Vault
        </button>
        <button type="button" class="btn btn-secondary restore-backup-btn" style="width: 100%; height: 46px;">
          Restore from Backup
        </button>
      </div>
    `;

    const tosCheckbox = card.querySelector('#tos-checkbox');
    const tosError = card.querySelector('#tos-error');
    const tosLabel = card.querySelector('#tos-label');

    // Clear error when user checks the box
    tosCheckbox.addEventListener('change', () => {
      if (tosCheckbox.checked) {
        tosError.textContent = '';
        tosError.style.display = 'none';
        tosLabel.classList.remove('tos-error-shake');
        try {
          localStorage.setItem('vaultguard_tos_agreed', 'true');
          localStorage.setItem('vaultguard_tos_date', new Date().toISOString());
        } catch (e) {}
      }
    });

    // Prevent default link behavior and show ToS/Privacy in a modal
    card.querySelectorAll('.tos-link').forEach(link => {
      link.addEventListener('click', (e) => {
        e.preventDefault();
        const type = link.dataset.tos;
        showTosOrPrivacyModal(type);
      });
    });

    function validateTos() {
      if (!tosCheckbox.checked) {
        tosError.textContent = 'Please agree to the Terms of Service and Privacy Policy to continue';
        tosError.style.display = 'block';
        tosLabel.classList.remove('tos-error-shake');
        // Trigger reflow to restart animation
        void tosLabel.offsetWidth;
        tosLabel.classList.add('tos-error-shake');
        return false;
      }
      try {
        localStorage.setItem('vaultguard_tos_agreed', 'true');
        localStorage.setItem('vaultguard_tos_date', new Date().toISOString());
      } catch (e) {}
      return true;
    }

    card.querySelector('.create-vault-btn').addEventListener('click', () => {
      if (!validateTos()) return;
      currentStep = 'create_password';
      render();
    });

    card.querySelector('.restore-backup-btn').addEventListener('click', () => {
      if (!validateTos()) return;
      currentStep = 'restore_backup';
      render();
    });
  }

  function showTosOrPrivacyModal(type) {
    const title = type === 'terms' ? 'Terms of Service' : 'Privacy Policy';
    const content = type === 'terms'
      ? `By using VaultGuard, you agree to the following terms:\n\n• 100% Offline & Private: All your passwords, logins, and private notes are saved only on this device. VaultGuard does not run cloud servers or hold copies of your data.\n• Master Password Responsibility: You are solely responsible for remembering your master password and keeping your recovery key safe. VaultGuard cannot recover or reset your password if lost.\n• Autofill & System Permissions: To enable automatic password filling and auto-saving, you agree to grant Android autofill permissions and set VaultGuard as default provider in Settings.\n• Safe & Personal Use: VaultGuard is provided free of charge for personal password security and is provided as-is without warranty.\n• Security First: You may not use VaultGuard for any unlawful activities or unauthorized access to third-party accounts.`
      : `Your privacy is our highest priority:\n\n• Zero Data Collection: We never collect, track, store, or sell any personal data, email addresses, or usage information.\n• Stored Strictly on Your Device: Your passwords, notes, and credentials never leave your phone. No cloud syncing or external servers are used.\n• No Trackers or Ads: VaultGuard contains zero ads, zero analytics SDKs, and zero telemetry tracking code.\n• Complete Local Encryption: All encryption keys and master secrets stay securely on your hardware. VaultGuard developers have zero access to your vault.\n• Full User Control: You can export your encrypted backup, change your settings, or wipe your vault completely at any time.`;

    showTosModal(title, content);
  }

  function showTosModal(title, content) {
    // Remove existing modal if any
    const existing = document.querySelector('.tos-modal-overlay');
    if (existing) existing.remove();

    const overlay = document.createElement('div');
    overlay.className = 'tos-modal-overlay';
    overlay.innerHTML = `
      <div class="tos-modal">
        <div class="tos-modal-header">
          <h3 class="tos-modal-title">${title}</h3>
          <button type="button" class="btn-icon tos-modal-close" title="Close">
            ${getIcon('x', { size: 20 })}
          </button>
        </div>
        <div class="tos-modal-body">
          ${content.split('\n').map(line => {
            if (line.startsWith('•')) {
              return `<div class="tos-bullet"><span class="tos-bullet-icon">${getIcon('checkCircle2', { size: 16 })}</span><span>${line.substring(2)}</span></div>`;
            }
            return line ? `<p>${line}</p>` : '';
          }).join('')}
        </div>
        <div class="tos-modal-footer">
          <button type="button" class="btn btn-primary tos-modal-ok" style="width: 100%; height: 44px;">I Understand</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);

    // Animate in
    requestAnimationFrame(() => overlay.classList.add('visible'));

    const close = () => {
      overlay.classList.remove('visible');
      setTimeout(() => overlay.remove(), 250);
    };

    overlay.querySelector('.tos-modal-close').addEventListener('click', close);
    overlay.querySelector('.tos-modal-ok').addEventListener('click', close);
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) close();
    });
  }

  function renderCreatePasswordStep(card) {
    const hasAgreedTos = localStorage.getItem('vaultguard_tos_agreed') === 'true';

    card.innerHTML = `
      ${renderStepper(2)}

      <div style="width: 100%; text-align: left;">
        <button type="button" class="btn-icon back-btn" style="margin-bottom: var(--space-2);" title="Back">
          ${getIcon('arrowLeft', { size: 20 })}
        </button>
        
        <h2 style="font-size: var(--font-2xl); font-weight: var(--weight-bold); margin-bottom: var(--space-1);">
          Create Master Password
        </h2>
        <p style="font-size: var(--font-sm); color: var(--text-secondary); margin-bottom: var(--space-5); line-height: var(--leading-normal);">
          This is the only password you need to remember. It protects all your saved logins on your phone.
        </p>

        <form class="create-pw-form" style="display: flex; flex-direction: column; gap: var(--space-4);">
          <div>
            <label style="font-size: var(--font-xs); font-weight: var(--weight-semibold); color: var(--text-secondary); text-transform: uppercase; margin-bottom: var(--space-1); display: block;">
              Master Password
            </label>
            <div style="position: relative; display: flex; align-items: center;">
              <input type="password" class="master-pw-input" placeholder="Min. 8 characters" autocomplete="new-password" required autofocus style="padding-right: 42px;" />
              <button type="button" class="btn-icon toggle-pw-1" style="position: absolute; right: 4px;" title="Show/hide">
                ${getIcon('eye', { size: 18 })}
              </button>
            </div>
            <div class="strength-meter-target" style="margin-top: var(--space-2);"></div>
          </div>

          <div>
            <label style="font-size: var(--font-xs); font-weight: var(--weight-semibold); color: var(--text-secondary); text-transform: uppercase; margin-bottom: var(--space-1); display: block;">
              Confirm Master Password
            </label>
            <div style="position: relative; display: flex; align-items: center;">
              <input type="password" class="confirm-pw-input" placeholder="Repeat your master password" autocomplete="new-password" required style="padding-right: 42px;" />
              <button type="button" class="btn-icon toggle-pw-2" style="position: absolute; right: 4px;" title="Show/hide">
                ${getIcon('eye', { size: 18 })}
              </button>
            </div>
          </div>

          <div class="signup-tos-group">
            <label class="signup-tos-label" id="signup-tos-label">
              <input type="checkbox" class="signup-tos-checkbox" id="signup-tos-checkbox" ${hasAgreedTos ? 'checked' : ''} />
              <span class="signup-tos-checkmark">${getIcon('check', { size: 14 })}</span>
              <span class="signup-tos-text">
                I agree to the <a href="#" class="tos-link" data-tos="terms">Terms of Service</a> & <a href="#" class="tos-link" data-tos="privacy">Privacy Policy</a>
              </span>
            </label>
            <div class="signup-tos-error" id="signup-tos-error"></div>
          </div>

          <div class="pw-error-msg" style="color: var(--color-danger); font-size: var(--font-xs); min-height: 16px;"></div>

          <button type="submit" class="btn btn-primary submit-create-btn" style="width: 100%; height: 50px; font-size: var(--font-md); margin-top: var(--space-1);">
            Create Vault & Generate Key
          </button>
        </form>
      </div>
    `;

    const pwInput = card.querySelector('.master-pw-input');
    const confirmInput = card.querySelector('.confirm-pw-input');
    const strengthTarget = card.querySelector('.strength-meter-target');
    const errorMsg = card.querySelector('.pw-error-msg');
    const form = card.querySelector('.create-pw-form');
    const toggle1 = card.querySelector('.toggle-pw-1');
    const toggle2 = card.querySelector('.toggle-pw-2');
    const signupTosCheckbox = card.querySelector('#signup-tos-checkbox');
    const signupTosError = card.querySelector('#signup-tos-error');
    const signupTosLabel = card.querySelector('#signup-tos-label');

    let visible1 = false;
    toggle1.addEventListener('click', () => {
      visible1 = !visible1;
      pwInput.type = visible1 ? 'text' : 'password';
      toggle1.innerHTML = getIcon(visible1 ? 'eyeOff' : 'eye', { size: 18 });
    });

    let visible2 = false;
    toggle2.addEventListener('click', () => {
      visible2 = !visible2;
      confirmInput.type = visible2 ? 'text' : 'password';
      toggle2.innerHTML = getIcon(visible2 ? 'eyeOff' : 'eye', { size: 18 });
    });

    pwInput.addEventListener('input', () => {
      renderStrengthMeter(strengthTarget, pwInput.value);
    });

    // Clear signup ToS error when checked
    signupTosCheckbox.addEventListener('change', () => {
      if (signupTosCheckbox.checked) {
        signupTosError.textContent = '';
        signupTosError.style.display = 'none';
        signupTosLabel.classList.remove('tos-error-shake');
        try {
          localStorage.setItem('vaultguard_tos_agreed', 'true');
          localStorage.setItem('vaultguard_tos_date', new Date().toISOString());
        } catch (e) {}
      }
    });

    // Allow clicking ToS links on signup step
    card.querySelectorAll('.tos-link').forEach(link => {
      link.addEventListener('click', (e) => {
        e.preventDefault();
        const type = link.dataset.tos;
        showTosOrPrivacyModal(type);
      });
    });

    card.querySelector('.back-btn').addEventListener('click', () => {
      currentStep = 'welcome';
      render();
    });

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const pw = pwInput.value;
      const confirm = confirmInput.value;

      if (!signupTosCheckbox.checked) {
        signupTosError.textContent = 'Please agree to the Terms of Service and Privacy Policy to continue';
        signupTosError.style.display = 'block';
        signupTosLabel.classList.remove('tos-error-shake');
        void signupTosLabel.offsetWidth;
        signupTosLabel.classList.add('tos-error-shake');
        return;
      }

      if (pw.length < 8) {
        errorMsg.textContent = 'Password must be at least 8 characters';
        return;
      }
      if (pw !== confirm) {
        errorMsg.textContent = 'Passwords do not match';
        return;
      }

      try {
        localStorage.setItem('vaultguard_tos_agreed', 'true');
        localStorage.setItem('vaultguard_tos_date', new Date().toISOString());
      } catch (e) {}

      errorMsg.textContent = '';
      const submitBtn = card.querySelector('.submit-create-btn');
      submitBtn.disabled = true;
      submitBtn.textContent = 'Setting up your vault...';

      try {
        const { recoveryKey } = await createVault(pw);
        generatedRecoveryKey = recoveryKey;
        currentStep = 'recovery_key';
        render();
      } catch (err) {
        errorMsg.textContent = err.message || 'Failed to create vault';
        submitBtn.disabled = false;
        submitBtn.textContent = 'Create Vault & Generate Key';
      }
    });
  }

  function renderRecoveryKeyStep(card) {
    card.innerHTML = `
      ${renderStepper(3)}

      <div style="width: 100%; text-align: center;">
        <div style="color: var(--accent-primary); margin-bottom: var(--space-3); display: flex; justify-content: center;">
          <div style="width: 64px; height: 64px; border-radius: var(--radius-full); background: var(--bg-surface); border: 1px solid var(--border-accent); display: flex; align-items: center; justify-content: center; box-shadow: 0 0 24px var(--accent-glow);">
            ${getIcon('key', { size: 32 })}
          </div>
        </div>
        
        <h2 style="font-size: var(--font-2xl); font-weight: var(--weight-bold); margin-bottom: var(--space-1);">Save Your Recovery Key</h2>
        <p style="font-size: var(--font-sm); color: var(--text-secondary); margin-bottom: var(--space-4); line-height: var(--leading-normal);">
          If you ever forget your master password, this recovery key is the <strong>only way</strong> to regain access to your vault.
        </p>

        <div class="recovery-key-box" data-selectable="true" style="margin-bottom: var(--space-3); font-size: var(--font-sm); letter-spacing: 0.05em;">
          ${generatedRecoveryKey}
        </div>

        <div style="display: flex; gap: var(--space-3); margin-bottom: var(--space-4);">
          <button type="button" class="btn btn-secondary copy-recovery-btn" style="flex: 1; height: 42px;">
            ${getIcon('copy', { size: 16 })} Copy Key
          </button>
          <button type="button" class="btn btn-secondary download-recovery-btn" style="flex: 1; height: 42px;">
            ${getIcon('download', { size: 16 })} Download .txt
          </button>
        </div>

        <div style="background: rgba(245, 158, 11, 0.08); border: 1px solid rgba(245, 158, 11, 0.25); border-radius: var(--radius-md); padding: var(--space-3); margin-bottom: var(--space-4); text-align: left;">
          <div style="display: flex; gap: var(--space-2); align-items: flex-start;">
            <span style="color: var(--color-warning); flex-shrink: 0; margin-top: 2px;">${getIcon('alertTriangle', { size: 16 })}</span>
            <span style="font-size: var(--font-xs); color: var(--text-primary); line-height: 1.4;">
              Save this key offline in a safe place. VaultGuard is private to your device and cannot reset your vault if you lose it.
            </span>
          </div>
        </div>

        <label style="display: flex; align-items: center; gap: var(--space-3); margin-bottom: var(--space-5); cursor: pointer; text-align: left; padding: var(--space-2) 0;">
          <input type="checkbox" class="confirm-saved-chk" style="width: 20px; height: 20px; accent-color: var(--accent-primary); flex-shrink: 0;" />
          <span style="font-size: var(--font-xs); color: var(--text-secondary); line-height: 1.3;">
            I have safely saved my recovery key offline
          </span>
        </label>

        <button type="button" class="btn btn-primary enter-vault-btn" style="width: 100%; height: 50px; font-size: var(--font-md); opacity: 0.5; pointer-events: none;">
          Complete Setup & Go to Vault
        </button>
      </div>
    `;

    const copyBtn = card.querySelector('.copy-recovery-btn');
    const downloadBtn = card.querySelector('.download-recovery-btn');
    const checkbox = card.querySelector('.confirm-saved-chk');
    const continueBtn = card.querySelector('.enter-vault-btn');

    copyBtn.addEventListener('click', async () => {
      if (generatedRecoveryKey) {
        const res = await copySensitiveText(generatedRecoveryKey);
        showToast(`Recovery key copied (auto-clears in ${res.clearSeconds}s)`, 'success');
      }
    });

    downloadBtn.addEventListener('click', () => {
      const content = `VAULTGUARD RECOVERY KEY\n====================\n\nKey: ${generatedRecoveryKey}\nCreated: ${new Date().toISOString()}\n\nIMPORTANT: Keep this file secure and offline. It can be used to unlock your VaultGuard vault if you forget your master password.`;
      const blob = new Blob([content], { type: 'text/plain' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `vaultguard-recovery-key-${new Date().toISOString().slice(0, 10)}.txt`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast('Recovery key downloaded', 'success');
    });

    checkbox.addEventListener('change', () => {
      if (checkbox.checked) {
        continueBtn.style.opacity = '1';
        continueBtn.style.pointerEvents = 'auto';
      } else {
        continueBtn.style.opacity = '0.5';
        continueBtn.style.pointerEvents = 'none';
      }
    });

    continueBtn.addEventListener('click', () => {
      showToast('Vault setup complete!', 'success');
      navigate('dashboard');
    });
  }

  function renderRestoreBackupStep(card) {
    card.innerHTML = `
      <div style="width: 100%; text-align: left;">
        <button type="button" class="btn-icon back-btn" style="margin-bottom: var(--space-3);" title="Back">
          ${getIcon('arrowLeft', { size: 20 })}
        </button>
        
        <h2 style="font-size: var(--font-2xl); font-weight: var(--weight-bold); margin-bottom: var(--space-1);">Restore Vault</h2>
        <p style="font-size: var(--font-sm); color: var(--text-secondary); margin-bottom: var(--space-4); line-height: var(--leading-normal);">
          Select an exported VaultGuard backup (.json) file or paste backup content to restore your vault.
        </p>

        <!-- Method Tabs: File vs Paste -->
        <div style="display: flex; gap: var(--space-2); margin-bottom: var(--space-4); background: var(--bg-surface-raised, rgba(128,128,128,0.08)); padding: 4px; border-radius: var(--radius-md);">
          <button type="button" class="tab-btn active-tab restore-tab-file" style="flex: 1; padding: 7px 12px; font-size: var(--font-xs); font-weight: var(--weight-semibold); border-radius: var(--radius-sm); border: none; cursor: pointer; background: var(--bg-surface); color: var(--text-primary); box-shadow: var(--shadow-sm);">
            Select File
          </button>
          <button type="button" class="tab-btn restore-tab-paste" style="flex: 1; padding: 7px 12px; font-size: var(--font-xs); font-weight: var(--weight-semibold); border-radius: var(--radius-sm); border: none; cursor: pointer; background: transparent; color: var(--text-secondary);">
            Paste JSON
          </button>
        </div>

        <form class="restore-form" style="display: flex; flex-direction: column; gap: var(--space-4);">
          <!-- Hidden real file input -->
          <input type="file" class="backup-file-input" accept=".json,application/json" style="display: none;" />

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

          <div>
            <label style="font-size: var(--font-xs); font-weight: var(--weight-semibold); color: var(--text-secondary); text-transform: uppercase; margin-bottom: var(--space-1); display: block;">
              Backup Decryption Password
            </label>
            <div style="position: relative; display: flex; align-items: center;">
              <input type="password" class="backup-pw-input" placeholder="Password used when exporting" required style="width: 100%; padding-right: 42px;" />
              <button type="button" class="btn-icon toggle-pw-btn" style="position: absolute; right: 4px;" title="Show/hide password">
                ${getIcon('eye', { size: 18 })}
              </button>
            </div>
          </div>

          <div class="restore-error-msg" style="color: var(--color-danger); font-size: var(--font-xs); min-height: 16px;"></div>

          <button type="submit" class="btn btn-primary submit-restore-btn" style="width: 100%; height: 50px; font-size: var(--font-md);">
            Decrypt & Restore Vault
          </button>
        </form>
      </div>
    `;

    card.querySelector('.back-btn').addEventListener('click', () => {
      currentStep = 'welcome';
      render();
    });

    const form = card.querySelector('.restore-form');
    const fileInput = card.querySelector('.backup-file-input');
    const pickFileBtn = card.querySelector('.pick-file-btn');
    const fileBtnText = card.querySelector('.file-btn-text');
    const selectedFileInfo = card.querySelector('.selected-file-info');
    const fileNameLabel = card.querySelector('.file-name-label');
    const filePane = card.querySelector('.file-selection-pane');
    const pastePane = card.querySelector('.paste-selection-pane');
    const tabFile = card.querySelector('.restore-tab-file');
    const tabPaste = card.querySelector('.restore-tab-paste');
    const pasteInput = card.querySelector('.backup-paste-input');
    const pwInput = card.querySelector('.backup-pw-input');
    const toggleBtn = card.querySelector('.toggle-pw-btn');
    const errorMsg = card.querySelector('.restore-error-msg');
    const submitBtn = card.querySelector('.submit-restore-btn');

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
      fileInput.click();
    });

    fileInput.addEventListener('change', () => {
      const file = fileInput.files?.[0];
      if (file) {
        selectedFile = file;
        fileBtnText.textContent = 'Change Backup File';
        fileNameLabel.textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
        selectedFileInfo.style.display = 'flex';
        errorMsg.textContent = '';
        pwInput.focus();
      }
    });

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const pw = pwInput.value;
      if (!pw) return;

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

      errorMsg.textContent = '';
      submitBtn.disabled = true;
      submitBtn.textContent = 'Decrypting & Restoring Vault...';

      try {
        const result = await importVaultBackup(fileContent, pw, 'overwrite');
        showToast(`Restored ${result.importedCount} entries successfully!`, 'success');
        navigate('lock');
      } catch (err) {
        errorMsg.textContent = err.message || 'Failed to restore backup';
        submitBtn.disabled = false;
        submitBtn.textContent = 'Decrypt & Restore Vault';
      }
    });
  }

  render();
}
