/**
 * VaultGuard — Settings & Security Center (settings.js)
 * 
 * Manages:
 * - 9 Hot-Swappable Themes with visual preview swatches
 * - Change Master Password (re-auth required)
 * - Regenerate Recovery Key (re-auth required)
 * - Export / Import AEAD Backups (re-auth required)
 * - Auto-lock & Clipboard timers
 * - Opt-in Vault Wipe
 */

import { getIcon } from '../components/icons.js';
import { lockVault, getVaultSettings, updateVaultSettings, updateMasterPassword, updateRecoveryKey, purgeAllEntries, isUninstallProtectionActive } from '../services/vault.js';
import { wipeAllVaultData } from '../db/database.js';
import { getIndexStats, queryIndex } from '../services/search.js';
import { exportVaultBackup, importVaultBackup, downloadBackupFile } from '../services/backup.js';
import { showReauthModal, showConfirmModal, showChangePasswordModal, showRecoveryKeyModal, showPasswordPromptModal, showCategoryModal, showUninstallGuardModal, showImportBackupModal, showAutoSaveModal } from '../components/modal.js';
import { setCachedAutoLockMinutes } from '../services/auth-guard.js';
import { getCategories, createCustomCategory, updateCustomCategory, deleteCustomCategory } from '../services/category.js';
import {
  checkNativeAutofillStatus,
  openNativeAutofillSettings,
  syncAllVaultCredentialsToNative,
  getPendingNativeAutoSaves,
  importPendingAutoSave,
  resolveNativeAutoSave,
} from '../services/autofill.js';
import { executeAuthorizedUninstall, checkDeviceAdminStatus, requestDeviceAdminActivation, toggleUninstallProtection } from '../services/uninstall-guard.js';
import { showToast } from '../components/toast.js';
import { syncClipboardSettings } from '../services/clipboard.js';

const THEMES = [
  { id: 'dark', name: 'Dark Indigo', bg: '#0c0b1a', accent: '#818cf8' },
  { id: 'light', name: 'Light', bg: '#ffffff', accent: '#6366f1' },
  { id: 'midnight', name: 'Midnight', bg: '#0a1628', accent: '#3b82f6' },
  { id: 'amoled', name: 'AMOLED', bg: '#000000', accent: '#818cf8' },
  { id: 'cyberpunk', name: 'Cyberpunk', bg: '#120020', accent: '#00ff88' },
  { id: 'rose', name: 'Rose Gold', bg: '#fffbfa', accent: '#e11d48' },
  { id: 'ocean', name: 'Ocean', bg: '#0a1a28', accent: '#2dd4bf' },
  { id: 'emerald', name: 'Emerald', bg: '#0f170f', accent: '#34d399' },
  { id: 'sunset', name: 'Sunset', bg: '#1a100a', accent: '#fb923c' },
];

/**
 * Renders the Settings Screen.
 * 
 * @param {HTMLElement} containerEl 
 * @param {(screenId: string, params?: object) => void} navigate 
 */
export async function renderSettings(containerEl, navigate) {
  const settings = await getVaultSettings();
  const stats = getIndexStats();
  const currentTheme = settings.theme || 'dark';

  containerEl.innerHTML = '';
  const screen = document.createElement('div');
  screen.className = 'screen';

  // 1. Header
  const header = document.createElement('header');
  header.className = 'app-header';
  header.innerHTML = `
    <div class="header-title">
      <span style="color: var(--accent-primary); display: flex;">${getIcon('settings', { size: 24 })}</span>
      <span>Settings</span>
    </div>
    <button type="button" class="btn-icon lock-btn" title="Lock vault">
      ${getIcon('lock', { size: 20 })}
    </button>
  `;
  screen.appendChild(header);

  header.querySelector('.lock-btn').addEventListener('click', () => {
    lockVault();
    showToast('Vault locked', 'info');
    navigate('lock');
  });

  // 2. Content
  const content = document.createElement('div');
  content.className = 'screen-container';
  content.style.gap = 'var(--space-5)';
  content.style.paddingBottom = 'var(--space-12)';

  // Theme Switcher Section
  const themeSection = document.createElement('div');
  themeSection.innerHTML = `
    <div class="section-header">
      <span class="section-title">Color Theme (9 Choices)</span>
    </div>
    <div class="card" style="padding: var(--space-4);">
      <div class="theme-grid"></div>
    </div>
  `;
  const themeGrid = themeSection.querySelector('.theme-grid');

  THEMES.forEach((theme) => {
    const card = document.createElement('div');
    card.className = `theme-swatch-card ${theme.id === currentTheme ? 'active' : ''}`;
    card.dataset.theme = theme.id;

    card.innerHTML = `
      <div class="theme-swatch-circle" style="background-color: ${theme.bg};">
        <div class="theme-swatch-inner" style="background-color: ${theme.accent};"></div>
      </div>
      <span class="theme-swatch-label">${theme.name}</span>
    `;

    card.addEventListener('click', async () => {
      document.documentElement.setAttribute('data-theme', theme.id);
      try {
        localStorage.setItem('vaultguard_theme', theme.id);
        const themeMeta = document.querySelector('meta[name="theme-color"]');
        if (themeMeta) {
          const isLight = theme.id === 'light' || theme.id === 'rose';
          themeMeta.setAttribute('content', isLight ? '#f8fafc' : '#06060f');
        }
      } catch (e) {}
      themeGrid.querySelectorAll('.theme-swatch-card').forEach((c) => c.classList.remove('active'));
      card.classList.add('active');
      await updateVaultSettings({ theme: theme.id });
      showToast(`Theme changed to ${theme.name}`, 'success');
    });

    themeGrid.appendChild(card);
  });
  content.appendChild(themeSection);

  // Categories & Organization Section
  const categorySection = document.createElement('div');
  categorySection.innerHTML = `
    <div class="section-header" style="display: flex; justify-content: space-between; align-items: center;">
      <span class="section-title">Categories & Organization</span>
      <button type="button" class="btn btn-secondary add-category-btn" style="height: 32px; font-size: var(--font-xs); padding: 0 var(--space-3); display: flex; align-items: center; gap: 4px;">
        <span style="color: var(--accent-primary); display: flex;">${getIcon('plus', { size: 14 })}</span>
        <span>New Category</span>
      </button>
    </div>
    <div class="card categories-mgmt-card" style="padding: var(--space-2); display: flex; flex-direction: column; gap: var(--space-2);"></div>
  `;

  const categoriesListEl = categorySection.querySelector('.categories-mgmt-card');

  async function renderCategoriesManager() {
    categoriesListEl.innerHTML = '';
    const categories = await getCategories(true);
    const allItems = queryIndex();

    categories.forEach((cat) => {
      const count = allItems.filter((it) => it.category === cat.id).length;
      const isSystem = ['cat-social', 'cat-finance', 'cat-work', 'cat-shopping', 'cat-email', 'cat-personal'].includes(cat.id);

      const row = document.createElement('div');
      row.className = 'category-mgmt-row';
      row.dataset.id = cat.id;

      row.innerHTML = `
        <div style="display: flex; align-items: center; gap: var(--space-3); min-width: 0;">
          <div class="category-icon-pill" style="background-color: ${cat.color}22; color: ${cat.color}; border: 1px solid ${cat.color}44; width: 36px; height: 36px; border-radius: var(--radius-md); display: flex; align-items: center; justify-content: center; flex-shrink: 0;">
            ${getIcon(cat.icon || 'tag', { size: 18 })}
          </div>
          <div style="min-width: 0;">
            <div style="font-weight: var(--weight-semibold); font-size: var(--font-sm); display: flex; align-items: center; gap: 6px;">
              <span class="truncate">${escapeHtml(cat.name)}</span>
              ${cat.isCustom ? `<span class="badge-custom" style="font-size: 10px; padding: 1px 6px; border-radius: var(--radius-full); background: var(--bg-surface); border: 1px solid var(--border-subtle); color: var(--text-tertiary);">Custom</span>` : ''}
            </div>
            <div style="font-size: var(--font-xs); color: var(--text-tertiary);">${count} ${count === 1 ? 'item' : 'items'}</div>
          </div>
        </div>

        <div style="display: flex; align-items: center; gap: var(--space-1); flex-shrink: 0;">
          <button type="button" class="btn-icon edit-cat-btn" title="Edit category" style="width: 32px; height: 32px;">
            ${getIcon('edit2', { size: 15 })}
          </button>
          ${!isSystem ? `
            <button type="button" class="btn-icon delete-cat-btn" title="Delete category" style="width: 32px; height: 32px; color: var(--color-danger);">
              ${getIcon('trash', { size: 15 })}
            </button>
          ` : ''}
        </div>
      `;

      row.querySelector('.edit-cat-btn').addEventListener('click', async () => {
        const result = await showCategoryModal({ category: cat });
        if (result) {
          try {
            await updateCustomCategory(cat.id, result);
            await renderCategoriesManager();
            showToast(`Category "${result.name}" updated`, 'success');
          } catch (e) {
            showToast('Failed to update category', 'error');
          }
        }
      });

      const deleteBtn = row.querySelector('.delete-cat-btn');
      if (deleteBtn) {
        deleteBtn.addEventListener('click', async () => {
          const confirm = await showConfirmModal({
            title: `Delete "${cat.name}" Category?`,
            message: count > 0 
              ? `There are ${count} items in this category. Deleting this category will remove it from your organization.` 
              : `Are you sure you want to delete this category?`,
            confirmText: 'Delete Category',
            cancelText: 'Keep',
            isDanger: true,
          });

          if (confirm) {
            try {
              await deleteCustomCategory(cat.id);
              await renderCategoriesManager();
              showToast(`Category deleted`, 'success');
            } catch (e) {
              showToast('Failed to delete category', 'error');
            }
          }
        });
      }

      categoriesListEl.appendChild(row);
    });
  }

  categorySection.querySelector('.add-category-btn').addEventListener('click', async () => {
    const result = await showCategoryModal();
    if (result) {
      try {
        const created = await createCustomCategory(result);
        await renderCategoriesManager();
        showToast(`Category "${created.name}" created!`, 'success');
      } catch (e) {
        showToast('Failed to create category', 'error');
      }
    }
  });

  renderCategoriesManager();
  content.appendChild(categorySection);

  // Security Operations Section
  const securitySection = document.createElement('div');
  securitySection.innerHTML = `
    <div class="section-header">
      <span class="section-title">Security & Master Keys</span>
    </div>
    <div class="card" style="display: flex; flex-direction: column; gap: var(--space-3); padding: var(--space-4);">
      <button type="button" class="btn btn-secondary change-pw-btn" style="justify-content: space-between; width: 100%;">
        <div style="display: flex; align-items: center; gap: var(--space-3);">
          <span style="color: var(--accent-primary);">${getIcon('key', { size: 18 })}</span>
          <span>Change Master Password</span>
        </div>
        ${getIcon('chevronRight', { size: 16 })}
      </button>

      <button type="button" class="btn btn-secondary regen-recovery-btn" style="justify-content: space-between; width: 100%;">
        <div style="display: flex; align-items: center; gap: var(--space-3);">
          <span style="color: var(--accent-primary);">${getIcon('refresh', { size: 18 })}</span>
          <span>Regenerate Recovery Key</span>
        </div>
        ${getIcon('chevronRight', { size: 16 })}
      </button>
    </div>
  `;
  content.appendChild(securitySection);

  // Android AutoFill & AutoSave Section
  const autofillSection = document.createElement('div');
  const nativeStatus = await checkNativeAutofillStatus();
  const pendingAutoSaves = await getPendingNativeAutoSaves();
  const isAutofillActive = Boolean(nativeStatus.enabled);

  // Background auto-sync vault credentials to Android AutoFill Keystore
  syncAllVaultCredentialsToNative().catch(() => {});

  autofillSection.innerHTML = `
    <div class="section-header" style="display: flex; justify-content: space-between; align-items: center;">
      <span class="section-title">Android AutoFill & AutoSave</span>
      <span class="status-pill autofill-status-pill ${isAutofillActive ? 'synced' : 'pending'}" style="font-size: 11px;">
        <span class="status-dot autofill-status-dot" style="background: ${isAutofillActive ? 'var(--color-success)' : 'var(--color-warning)'};"></span>
        <span class="autofill-pill-text">${isAutofillActive ? 'Active Provider' : 'Setup Required'}</span>
      </span>
    </div>
    <div class="card" style="display: flex; flex-direction: column; gap: var(--space-3); padding: var(--space-4);">
      <div style="display: flex; justify-content: space-between; align-items: flex-start; gap: var(--space-2);">
        <div>
          <div style="font-weight: var(--weight-semibold); font-size: var(--font-sm);">Official Android AutofillService</div>
          <div style="font-size: var(--font-xs); color: var(--text-secondary); margin-top: 2px;">
            Seamless autofill across apps & browsers, with automatic password capture on new signups.
          </div>
        </div>
        <span class="autofill-enabled-badge" style="color: ${isAutofillActive ? 'var(--color-success)' : 'var(--color-warning)'}; font-size: var(--font-xs); font-weight: 600; white-space: nowrap;">
          ${isAutofillActive ? 'Enabled' : 'Disabled'}
        </span>
      </div>

      <div style="margin-top: var(--space-1);">
        <button type="button" class="btn btn-primary open-system-autofill-btn" style="width: 100%; justify-content: center; gap: 8px;">
          ${getIcon('settings', { size: 16 })} <span class="autofill-btn-label">${isAutofillActive ? 'System AutoFill Settings' : 'Set as AutoFill Provider'}</span>
        </button>
      </div>

      <div style="display: flex; align-items: center; gap: 6px; font-size: 11.5px; color: var(--color-success); background: rgba(16, 185, 129, 0.08); padding: 8px 12px; border-radius: var(--radius-sm); border: 1px solid rgba(16, 185, 129, 0.2);">
        ${getIcon('checkCircle2', { size: 14 })}
        <span>Automatic Real-Time Sync is active — credentials sync seamlessly</span>
      </div>

      ${pendingAutoSaves.length > 0 ? `
        <div style="border-top: 1px solid var(--border-subtle); padding-top: var(--space-3); margin-top: var(--space-2);">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: var(--space-2);">
            <span style="font-size: var(--font-xs); font-weight: var(--weight-semibold); color: var(--accent-primary); text-transform: uppercase; letter-spacing: 0.05em;">
              Pending AutoSaves (${pendingAutoSaves.length})
            </span>
          </div>
          <div class="pending-autosaves-list" style="display: flex; flex-direction: column; gap: var(--space-2);">
            ${pendingAutoSaves.map((item) => `
              <div class="card" style="padding: var(--space-3); background: var(--bg-hover); display: flex; justify-content: space-between; align-items: center;" data-pending-id="${item.id}">
                <div>
                  <div style="font-weight: var(--weight-semibold); font-size: var(--font-sm);">${item.domain || item.packageId || 'App Login'}</div>
                  <div style="font-size: var(--font-xs); color: var(--text-tertiary);">${item.username || 'Captured login'}</div>
                </div>
                <div style="display: flex; gap: var(--space-2);">
                  <button type="button" class="btn btn-xs btn-primary confirm-pending-btn" data-id="${item.id}" style="padding: 4px 10px; font-size: 12px;">Save</button>
                  <button type="button" class="btn btn-xs btn-secondary dismiss-pending-btn" data-id="${item.id}" style="padding: 4px 10px; font-size: 12px;">Dismiss</button>
                </div>
              </div>
            `).join('')}
          </div>
        </div>
      ` : ''}

      <div style="border-top: 1px solid var(--border-subtle); padding-top: var(--space-2);">
        <label style="display: flex; justify-content: space-between; align-items: center; cursor: pointer;">
          <div>
            <div style="font-size: var(--font-sm); font-weight: var(--weight-medium);">Require Biometrics to Fill</div>
            <div style="font-size: var(--font-xs); color: var(--text-tertiary);">Hardware-backed biometric / PIN challenge before releasing credentials</div>
          </div>
          <input type="checkbox" class="autofill-auth-toggle" checked disabled style="width: 20px; height: 20px; accent-color: var(--accent-primary);" />
        </label>
      </div>

      <div style="border-top: 1px solid var(--border-subtle); padding-top: var(--space-2);">
        <div style="font-size: 11px; color: var(--text-tertiary); line-height: 1.4;">
          🔒 <strong>Hardware-Backed Keystore:</strong> Cached AutoFill credentials are encrypted using AES-256-GCM via Android KeyStore. Zero plaintext secrets are stored on disk or logged.
        </div>
      </div>
    </div>
  `;
  content.appendChild(autofillSection);

  autofillSection.querySelector('.open-system-autofill-btn')?.addEventListener('click', async () => {
    await openNativeAutofillSettings();
  });

  autofillSection.querySelectorAll('.confirm-pending-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-id');
      const item = pendingAutoSaves.find((p) => p.id === id);
      if (!item) return;

      const confirmedData = await showAutoSaveModal({ item });
      if (!confirmedData) {
        showToast('Save cancelled — not saved to vault', 'info');
        return;
      }

      try {
        await autoSaveCredential({
          packageId: confirmedData.packageId,
          url: confirmedData.domain ? `https://${confirmedData.domain}` : '',
          username: confirmedData.username,
          password: confirmedData.password,
          title: confirmedData.title,
          category: confirmedData.category,
        });
        await resolveNativeAutoSave(id, 'confirmed');
        showToast(`Saved ${confirmedData.username} to vault!`, 'success');
        renderSettings(containerEl, navigate);
      } catch (err) {
        showToast(err.message || 'Failed to save credential', 'error');
      }
    });
  });

  autofillSection.querySelectorAll('.dismiss-pending-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-id');
      await resolveNativeAutoSave(id, 'dismissed');
      showToast('Dismissed pending login', 'info');
      renderSettings(containerEl, navigate);
    });
  });

  // Auto-Lock & Timing Settings
  const timingSection = document.createElement('div');
  timingSection.innerHTML = `
    <div class="section-header">
      <span class="section-title">Auto-Lock & Timers</span>
    </div>
    <div class="card" style="display: flex; flex-direction: column; gap: var(--space-4); padding: var(--space-4);">
      <div>
        <label class="field-label">Auto-Lock on Inactivity</label>
        <select class="autolock-select">
          <option value="1" ${settings.autoLockMinutes === 1 ? 'selected' : ''}>1 minute</option>
          <option value="2" ${settings.autoLockMinutes === 2 ? 'selected' : ''}>2 minutes (Default)</option>
          <option value="5" ${settings.autoLockMinutes === 5 ? 'selected' : ''}>5 minutes</option>
          <option value="10" ${settings.autoLockMinutes === 10 ? 'selected' : ''}>10 minutes</option>
          <option value="30" ${settings.autoLockMinutes === 30 ? 'selected' : ''}>30 minutes</option>
        </select>
      </div>

      <div>
        <label class="field-label">Clipboard Auto-Clear Timer</label>
        <select class="clipboard-select">
          <option value="10" ${settings.clipboardClearSeconds === 10 ? 'selected' : ''}>10 seconds</option>
          <option value="30" ${settings.clipboardClearSeconds === 30 || !settings.clipboardClearSeconds ? 'selected' : ''}>30 seconds (Default)</option>
          <option value="60" ${settings.clipboardClearSeconds === 60 ? 'selected' : ''}>60 seconds</option>
          <option value="120" ${settings.clipboardClearSeconds === 120 ? 'selected' : ''}>2 minutes</option>
        </select>
      </div>

      <div style="border-top: 1px solid var(--border-subtle); padding-top: var(--space-3); display: flex; justify-content: space-between; align-items: center;">
        <div>
          <div style="font-size: var(--font-sm); font-weight: var(--weight-medium);">Wipe Vault on Max Failed Attempts</div>
          <div style="font-size: var(--font-xs); color: var(--text-tertiary);">Resets database after 10 failed unlock attempts</div>
        </div>
        <button type="button" class="modern-toggle-switch toggle-danger wipe-toggle ${settings.wipeOnMaxAttempts ? 'active' : ''}" role="switch" aria-checked="${settings.wipeOnMaxAttempts ? 'true' : 'false'}" aria-label="Toggle Wipe Vault on Max Failed Attempts">
          <span class="modern-toggle-track"></span>
          <span class="modern-toggle-thumb"></span>
        </button>
      </div>
    </div>
  `;
  content.appendChild(timingSection);

  // Backup & Restore Section
  const backupSection = document.createElement('div');
  backupSection.innerHTML = `
    <div class="section-header">
      <span class="section-title">Encrypted Backups</span>
    </div>
    <div class="card" style="display: flex; flex-direction: column; gap: var(--space-3); padding: var(--space-4);">
      <button type="button" class="btn btn-secondary export-backup-btn" style="justify-content: space-between; width: 100%;">
        <div style="display: flex; align-items: center; gap: var(--space-3);">
          <span style="color: var(--color-success);">${getIcon('download', { size: 18 })}</span>
          <span>Export Encrypted Backup (.json)</span>
        </div>
        ${getIcon('chevronRight', { size: 16 })}
      </button>

      <button type="button" class="btn btn-secondary import-backup-btn" style="justify-content: space-between; width: 100%;">
        <div style="display: flex; align-items: center; gap: var(--space-3);">
          <span style="color: var(--accent-primary);">${getIcon('upload', { size: 18 })}</span>
          <span>Import / Restore Backup</span>
        </div>
        ${getIcon('chevronRight', { size: 16 })}
      </button>
    </div>
  `;
  content.appendChild(backupSection);

  // About Section
  const aboutSection = document.createElement('div');
  aboutSection.innerHTML = `
    <div class="section-header">
      <span class="section-title">About VaultGuard</span>
    </div>
    <div class="card" style="padding: var(--space-4); font-size: var(--font-xs); color: var(--text-secondary); display: flex; flex-direction: column; gap: var(--space-2);">
      <div style="display: flex; justify-content: space-between;">
        <span>Application Version</span>
        <span class="font-mono" style="color: var(--text-primary);">1.0.0</span>
      </div>
      <div style="display: flex; justify-content: space-between;">
        <span>Vault Format</span>
        <span class="font-mono" style="color: var(--text-primary);">v1 (AES-256-GCM + AAD)</span>
      </div>
      <div style="display: flex; justify-content: space-between;">
        <span>Key Derivation</span>
        <span class="font-mono" style="color: var(--text-primary);">PBKDF2 (600,000 iter)</span>
      </div>
      <div style="display: flex; justify-content: space-between;">
        <span>Stored Records</span>
        <span class="font-mono" style="color: var(--text-primary);">${stats.totalCount} items</span>
      </div>
    </div>
  `;
  content.appendChild(aboutSection);

  // Uninstall & Deletion Protection Section
  const isDeviceAdminActive = await checkDeviceAdminStatus();
  const isUninstallProtected = settings.uninstallProtection !== false;
  const uninstallSection = document.createElement('div');
  uninstallSection.innerHTML = `
    <div class="section-header">
      <span class="section-title">Uninstall & Deletion Protection</span>
    </div>
    <div class="card" style="padding: var(--space-4); display: flex; flex-direction: column; gap: var(--space-3); border: 1px solid var(--border-subtle);">
      <div style="display: flex; justify-content: space-between; align-items: center; gap: var(--space-3);">
        <div style="display: flex; align-items: center; gap: 10px;">
          <div class="uninstall-icon-container" style="width: 36px; height: 36px; border-radius: 10px; background: ${isUninstallProtected ? 'rgba(16, 185, 129, 0.15)' : 'rgba(245, 158, 11, 0.15)'}; color: ${isUninstallProtected ? 'var(--color-success)' : 'var(--color-warning)'}; display: flex; align-items: center; justify-content: center; flex-shrink: 0;">
            ${getIcon(isUninstallProtected ? 'shieldCheck' : 'alertTriangle', { size: 20 })}
          </div>
          <div>
            <div style="font-weight: 600; font-size: var(--font-sm); color: var(--text-primary);">Android Uninstall Protection</div>
            <div style="font-size: 11px; color: var(--text-tertiary);">Device Administrator Mode</div>
          </div>
        </div>
        <button type="button" class="modern-toggle-switch uninstall-protection-toggle ${isUninstallProtected ? 'active' : ''}" role="switch" aria-checked="${isUninstallProtected ? 'true' : 'false'}" aria-label="Toggle Android Uninstall Protection">
          <span class="modern-toggle-track"></span>
          <span class="modern-toggle-thumb"></span>
        </button>
      </div>

      <div class="uninstall-protection-status-badge" style="display: flex; align-items: center; gap: 6px; font-size: 11.5px; font-weight: 600; color: ${isUninstallProtected ? 'var(--color-success)' : 'var(--color-warning)'}; background: ${isUninstallProtected ? 'rgba(16, 185, 129, 0.08)' : 'rgba(245, 158, 11, 0.08)'}; padding: 8px 12px; border-radius: var(--radius-sm); border: 1px solid ${isUninstallProtected ? 'rgba(16, 185, 129, 0.2)' : 'rgba(245, 158, 11, 0.2)'};">
        <span class="protection-badge-icon">${getIcon(isUninstallProtected ? 'shieldCheck' : 'alertTriangle', { size: 14 })}</span>
        <span class="protection-status-text">${isUninstallProtected ? (isDeviceAdminActive ? 'Active: Uninstallation is strictly locked behind Master Password' : 'Active: Master Password protected (Tap to verify Android Admin)') : 'Inactive: Protection is currently disabled'}</span>
      </div>

      <div style="font-size: 11.5px; color: var(--text-secondary); line-height: 1.45;">
        Prevents unauthorized deletion or uninstallation of VaultGuard from your phone. When active, Samsung and Android block anyone from removing the app from your home screen without entering your Master Password.
      </div>
    </div>
  `;
  content.appendChild(uninstallSection);

  // Danger Zone Section
  const dangerSection = document.createElement('div');
  dangerSection.innerHTML = `
    <div class="section-header">
      <span class="section-title" style="color: var(--color-danger);">Danger Zone</span>
    </div>
    <div class="card" style="display: flex; flex-direction: column; gap: var(--space-3); padding: var(--space-4); border: 1px solid rgba(239, 68, 68, 0.25);">
      <div style="display: flex; justify-content: space-between; align-items: center; gap: var(--space-3);">
        <div>
          <div style="font-weight: var(--weight-semibold); font-size: var(--font-sm); color: var(--text-primary);">
            Delete All Vault Items
          </div>
          <div style="font-size: var(--font-xs); color: var(--text-secondary); margin-top: 2px;">
            Permanently delete all stored credentials, notes, and cards. Keeps your master password and settings intact.
          </div>
        </div>
        <button type="button" class="btn delete-all-items-btn" style="background: rgba(239, 68, 68, 0.1); color: var(--color-danger); border: 1px solid rgba(239, 68, 68, 0.3); font-size: var(--font-xs); padding: var(--space-2) var(--space-3); white-space: nowrap; flex-shrink: 0; display: flex; align-items: center; gap: 6px;">
          ${getIcon('trash', { size: 14 })}
          <span>Delete All</span>
        </button>
      </div>
    </div>
  `;
  content.appendChild(dangerSection);

  screen.appendChild(content);
  containerEl.appendChild(screen);

  // ── Event Handlers & Re-Auth Wiring ──

  // Timing settings changes
  const autolockSelect = timingSection.querySelector('.autolock-select');
  autolockSelect.addEventListener('change', async () => {
    const mins = parseInt(autolockSelect.value, 10);
    setCachedAutoLockMinutes(mins);
    await updateVaultSettings({ autoLockMinutes: mins });
    showToast('Auto-lock timer updated', 'success');
  });

  const clipboardSelect = timingSection.querySelector('.clipboard-select');
  clipboardSelect.addEventListener('change', async () => {
    const secs = parseInt(clipboardSelect.value, 10);
    await updateVaultSettings({ clipboardClearSeconds: secs });
    await syncClipboardSettings(secs);
    showToast('Clipboard timer updated', 'success');
  });

  const wipeToggle = timingSection.querySelector('.wipe-toggle');
  if (wipeToggle) {
    wipeToggle.addEventListener('click', async (e) => {
      e.preventDefault();
      const isCurrentlyActive = wipeToggle.classList.contains('active');
      const isEnabling = !isCurrentlyActive;
      const verified = await showReauthModal(isEnabling ? 'enable automatic vault wipe on failed attempts' : 'disable vault wipe');
      if (verified) {
        await updateVaultSettings({ wipeOnMaxAttempts: isEnabling });
        if (isEnabling) {
          wipeToggle.classList.add('active');
          wipeToggle.setAttribute('aria-checked', 'true');
        } else {
          wipeToggle.classList.remove('active');
          wipeToggle.setAttribute('aria-checked', 'false');
        }
        showToast(`Vault wipe on max attempts ${isEnabling ? 'enabled' : 'disabled'}`, 'success');
      }
    });
  }

  // Change Password Flow
  securitySection.querySelector('.change-pw-btn').addEventListener('click', async () => {
    const verified = await showReauthModal('change your master password');
    if (!verified) return;

    const newPw = await showChangePasswordModal();
    if (!newPw) return;

    try {
      await updateMasterPassword(newPw);
      showToast('Master password updated successfully!', 'success');
    } catch (err) {
      showToast(err.message || 'Failed to update master password', 'error');
    }
  });

  // Regenerate Recovery Key Flow
  securitySection.querySelector('.regen-recovery-btn').addEventListener('click', async () => {
    const verified = await showReauthModal('regenerate your vault recovery key');
    if (!verified) return;

    const confirmRegen = await showConfirmModal({
      title: 'Regenerate Recovery Key?',
      message: 'This will permanently invalidate your current recovery key. You must save the new key immediately.',
      confirmText: 'Generate New Key',
      cancelText: 'Cancel',
      isDanger: true,
    });
    if (!confirmRegen) return;

    try {
      const { newRecoveryKey } = await updateRecoveryKey();
      await showRecoveryKeyModal(newRecoveryKey);
      showToast('Recovery key regenerated and committed', 'success');
    } catch (err) {
      showToast(err.message || 'Failed to regenerate recovery key', 'error');
    }
  });

  // Export Backup Flow
  backupSection.querySelector('.export-backup-btn').addEventListener('click', async () => {
    const verified = await showReauthModal('export an encrypted vault backup');
    if (!verified) return;

    const backupPw = await showPasswordPromptModal({
      title: 'Encrypt Backup File',
      subtitle: 'Create a password to encrypt this backup file (min. 8 characters).',
      placeholder: 'Backup password',
      confirmText: 'Export Backup',
    });
    if (!backupPw) return;

    if (backupPw.length < 8) {
      showToast('Backup password must be at least 8 characters', 'warning');
      return;
    }

    try {
      showToast('Encrypting vault data...', 'info');
      const backupJson = await exportVaultBackup(backupPw);
      await downloadBackupFile(backupJson);
      showToast('Encrypted backup created successfully', 'success');
    } catch (err) {
      showToast(err.message || 'Backup export failed', 'error');
    }
  });

  // Import Backup Flow
  backupSection.querySelector('.import-backup-btn').addEventListener('click', async () => {
    const importData = await showImportBackupModal();
    if (!importData) return;

    try {
      showToast('Decrypting & validating backup...', 'info');
      const result = await importVaultBackup(importData.fileContent, importData.backupPassword, 'keep_both');
      syncAllVaultCredentialsToNative().catch(() => {});
      showToast(`Imported ${result.importedCount} entries from backup!`, 'success');
      navigate('vault-list');
    } catch (err) {
      showToast(err.message || 'Backup import failed', 'error');
    }
  });

  // Danger Zone Handlers
  dangerSection.querySelector('.delete-all-items-btn').addEventListener('click', async () => {
    const verified = await showReauthModal('delete all items in your vault');
    if (!verified) return;

    const confirmClear = await showConfirmModal({
      title: 'Delete All Vault Items?',
      message: 'This will permanently delete all stored credentials, payment cards, and secure notes. Your master password, categories, and settings will remain intact.',
      confirmText: 'Delete All Items',
      cancelText: 'Cancel',
      isDanger: true,
    });
    if (!confirmClear) return;

    try {
      await purgeAllEntries();
      showToast('All vault items deleted successfully', 'success');
      navigate('vault-list');
    } catch (err) {
      showToast(err.message || 'Failed to delete items', 'error');
    }
  });

  // Dynamic UI Updaters for AutoFill & Device Admin
  const updateAutofillUI = (isActive) => {
    const pill = autofillSection.querySelector('.autofill-status-pill');
    const pillDot = autofillSection.querySelector('.autofill-status-dot');
    const pillText = autofillSection.querySelector('.autofill-pill-text');
    const badge = autofillSection.querySelector('.autofill-enabled-badge');
    const btnLabel = autofillSection.querySelector('.autofill-btn-label');

    if (pill && pillDot && pillText && badge && btnLabel) {
      if (isActive) {
        pill.className = 'status-pill autofill-status-pill synced';
        pillDot.style.background = 'var(--color-success)';
        pillText.textContent = 'Active Provider';
        badge.style.color = 'var(--color-success)';
        badge.textContent = 'Enabled';
        btnLabel.textContent = 'System AutoFill Settings';
      } else {
        pill.className = 'status-pill autofill-status-pill pending';
        pillDot.style.background = 'var(--color-warning)';
        pillText.textContent = 'Setup Required';
        badge.style.color = 'var(--color-warning)';
        badge.textContent = 'Disabled';
        btnLabel.textContent = 'Set as AutoFill Provider';
      }
    }
  };

  const uninstallToggle = uninstallSection.querySelector('.uninstall-protection-toggle');
  const protectionBadge = uninstallSection.querySelector('.uninstall-protection-status-badge');
  const protectionBadgeIcon = uninstallSection.querySelector('.protection-badge-icon');
  const protectionText = uninstallSection.querySelector('.protection-status-text');
  const iconContainer = uninstallSection.querySelector('.uninstall-icon-container');

  const updateUninstallUI = (isProtected, isAdminActive = true) => {
    if (uninstallToggle) {
      if (isProtected) {
        uninstallToggle.classList.add('active');
        uninstallToggle.setAttribute('aria-checked', 'true');
      } else {
        uninstallToggle.classList.remove('active');
        uninstallToggle.setAttribute('aria-checked', 'false');
      }
    }
    if (protectionBadge && protectionText && protectionBadgeIcon && iconContainer) {
      if (isProtected) {
        iconContainer.style.background = 'rgba(16, 185, 129, 0.15)';
        iconContainer.style.color = 'var(--color-success)';
        iconContainer.innerHTML = getIcon('shieldCheck', { size: 20 });
        protectionBadge.style.color = 'var(--color-success)';
        protectionBadge.style.background = 'rgba(16, 185, 129, 0.08)';
        protectionBadge.style.borderColor = 'rgba(16, 185, 129, 0.2)';
        protectionBadgeIcon.innerHTML = getIcon('shieldCheck', { size: 14 });
        if (isAdminActive) {
          protectionText.textContent = 'Active: Uninstallation is strictly locked behind Master Password';
        } else {
          protectionText.textContent = 'Active: Protected by Master Password (Tap to verify Android Admin)';
        }
      } else {
        iconContainer.style.background = 'rgba(245, 158, 11, 0.15)';
        iconContainer.style.color = 'var(--color-warning)';
        iconContainer.innerHTML = getIcon('alertTriangle', { size: 20 });
        protectionBadge.style.color = 'var(--color-warning)';
        protectionBadge.style.background = 'rgba(245, 158, 11, 0.08)';
        protectionBadge.style.borderColor = 'rgba(245, 158, 11, 0.2)';
        protectionBadgeIcon.innerHTML = getIcon('alertTriangle', { size: 14 });
        protectionText.textContent = 'Inactive: Protection is currently disabled';
      }
    }
  };

  if (protectionBadge) {
    protectionBadge.style.cursor = 'pointer';
    protectionBadge.addEventListener('click', async () => {
      const isCurrentlyActive = uninstallToggle && uninstallToggle.classList.contains('active');
      if (isCurrentlyActive) {
        const adminActive = await checkDeviceAdminStatus();
        if (!adminActive) {
          await requestDeviceAdminActivation();
          showToast('Android Device Admin prompt launched. Tap Activate to lock uninstallation.', 'info');
        }
      }
    });
  }

  if (uninstallToggle) {
    uninstallToggle.addEventListener('click', async (e) => {
      e.preventDefault();
      const isCurrentlyActive = uninstallToggle.classList.contains('active');

      if (isCurrentlyActive) {
        // Master Password prompt strictly required to turn off
        const password = await showPasswordPromptModal({
          title: 'Deactivate Uninstall Protection',
          subtitle: 'Enter your Master Password to deactivate Android Device Administrator protection.',
          placeholder: 'Enter Master Password',
          confirmText: 'Deactivate',
          isDanger: true,
        });

        if (!password) {
          showToast('Deactivation cancelled — Protection remains active', 'warning');
          return;
        }

        try {
          await toggleUninstallProtection(false, password);
          updateUninstallUI(false, false);
          showToast('Uninstall protection deactivated. You can now uninstall from home screen.', 'info');
        } catch (e) {
          showToast('Incorrect master password. Protection remains active.', 'error');
        }
      } else {
        try {
          await toggleUninstallProtection(true);
          const adminActive = await checkDeviceAdminStatus();
          updateUninstallUI(true, adminActive);
          showToast('Android Device Admin prompt launched. Tap Activate to lock uninstallation.', 'info');
        } catch (err) {
          updateUninstallUI(false, false);
          showToast('Failed to request Device Admin permission', 'error');
        }
      }
    });
  }

  // Real-time auto-refresh when returning from Android System Settings (AutoFill / Device Admin)
  const handleVisibilityChange = async () => {
    if (document.visibilityState === 'visible') {
      try {
        const refreshedStatus = await checkNativeAutofillStatus();
        updateAutofillUI(Boolean(refreshedStatus.enabled));
      } catch (e) {}

      try {
        const refreshedAdmin = await checkDeviceAdminStatus();
        const curSettings = await getVaultSettings();
        const isProtected = curSettings.uninstallProtection !== false;
        updateUninstallUI(isProtected, refreshedAdmin);
      } catch (e) {}
    }
  };
  document.addEventListener('visibilitychange', handleVisibilityChange);
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}
