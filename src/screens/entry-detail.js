/**
 * VaultGuard — Entry Detail & Editor Screen (entry-detail.js)
 * 
 * Supports:
 * - Create, View, Edit modes for all 4 types (Login, Card, Note, Identity)
 * - Masked fields with show/hide and hold-to-reveal
 * - Live password strength meter
 * - Unsaved changes guard on back navigation
 * - Delete entry with confirmation modal
 */

import { getIcon } from '../components/icons.js';
import { getActiveVEK } from '../services/vault.js';
import { encryptEntry, decryptEntry } from '../crypto/encryption.js';
import { getEntryById, saveEntry, deleteEntry } from '../db/database.js';
import { getCategories } from '../services/category.js';
import { updateIndexEntry, removeIndexEntry } from '../services/search.js';
import { copySensitiveText } from '../services/clipboard.js';
import { renderStrengthMeter } from '../components/strength-meter.js';
import { createCategoryPicker } from '../components/category-picker.js';
import { showConfirmModal } from '../components/modal.js';
import { showToast } from '../components/toast.js';
import { detectPackageFromInput, getAppInfo, getAppNameFromPackage, syncCredentialToNative, deleteCredentialFromNative } from '../services/autofill.js';
import { showAppPickerModal } from '../components/app-picker-modal.js';
import { getBrandLogoSvg, getAppLogoHtml } from '../components/brand-logos.js';
import { showPasswordGeneratorModal } from '../components/password-generator-modal.js';

/**
 * Extracts all currently entered field values from the form.
 * @param {HTMLFormElement} form 
 * @param {string} type 
 * @returns {object}
 */
export function extractFormDraft(form, type) {
  if (!form) return {};
  const formData = new FormData(form);
  const draft = {
    title: formData.get('title')?.toString() || '',
    category: formData.get('category')?.toString() || 'cat-personal',
    isFavorite: (form.querySelector?.('input[name="isFavorite"]')?.checked !== undefined) 
      ? Boolean(form.querySelector('input[name="isFavorite"]')?.checked) 
      : (formData.get('isFavorite') === 'on'),
  };

  if (type === 'login') {
    draft.url = formData.get('url')?.toString() || '';
    draft.username = formData.get('username')?.toString() || '';
    draft.password = formData.get('password')?.toString() || '';
    draft.androidPackage = formData.get('androidPackage')?.toString() || '';
    draft.notes = formData.get('notes')?.toString() || '';
  } else if (type === 'card') {
    draft.cardholderName = formData.get('cardholderName')?.toString() || '';
    draft.cardNumber = formData.get('cardNumber')?.toString() || '';
    draft.expMonth = formData.get('expMonth')?.toString() || '';
    draft.expYear = formData.get('expYear')?.toString() || '';
    draft.cvv = formData.get('cvv')?.toString() || '';
    draft.pin = formData.get('pin')?.toString() || '';
    draft.notes = formData.get('notes')?.toString() || '';
  } else if (type === 'note') {
    draft.content = formData.get('content')?.toString() || '';
  } else if (type === 'identity') {
    draft.firstName = formData.get('firstName')?.toString() || '';
    draft.lastName = formData.get('lastName')?.toString() || '';
    draft.email = formData.get('email')?.toString() || '';
    draft.phone = formData.get('phone')?.toString() || '';
    draft.address1 = formData.get('address1')?.toString() || '';
    draft.city = formData.get('city')?.toString() || '';
    draft.state = formData.get('state')?.toString() || '';
    draft.zip = formData.get('zip')?.toString() || '';
    draft.notes = formData.get('notes')?.toString() || '';
  }

  return draft;
}

/**
 * Renders the Entry Detail / Create / Edit Screen.
 * 
 * @param {HTMLElement} containerEl 
 * @param {(screenId: string, params?: object) => void} navigate 
 * @param {object} params - { id?: string, type?: 'login'|'card'|'note'|'identity', mode?: 'view'|'edit'|'create', generatedPassword?: string, draft?: object }
 */
export async function renderEntryDetail(containerEl, navigate, params = {}) {
  const isCreate = params.mode === 'create' || !params.id;
  let entryType = params.type || 'login';
  const entryId = params.id || crypto.randomUUID();

  let initialPayload = null;
  let currentRecord = null;
  let isDirty = false;

  const categories = await getCategories();

  if (params.draft) {
    // Restore preserved draft values across navigation
    if (!isCreate && params.id) {
      currentRecord = await getEntryById(params.id);
      entryType = params.type || currentRecord?.type || 'login';
    }
    initialPayload = {
      ...getDefaultPayload(entryType),
      ...params.draft,
    };
    if (params.generatedPassword && entryType === 'login') {
      initialPayload.password = params.generatedPassword;
    }
    if (!currentRecord) {
      currentRecord = {
        id: entryId,
        type: entryType,
        category: params.draft.category || 'cat-personal',
        isFavorite: Boolean(params.draft.isFavorite),
      };
    } else {
      if (params.draft.category) currentRecord.category = params.draft.category;
      if (params.draft.isFavorite !== undefined) currentRecord.isFavorite = params.draft.isFavorite;
    }
    isDirty = true;
  } else if (!isCreate) {
    currentRecord = await getEntryById(params.id);
    if (!currentRecord) {
      showToast('Entry not found', 'error');
      navigate('vault-list');
      return;
    }
    entryType = currentRecord.type;
    const vek = getActiveVEK();
    try {
      initialPayload = await decryptEntry(currentRecord.ciphertext, currentRecord.iv, vek, currentRecord.id, currentRecord.type);
    } catch (e) {
      showToast('Failed to decrypt entry: data corrupted', 'error');
      navigate('vault-list');
      return;
    }
  } else {
    initialPayload = getDefaultPayload(entryType);
    if (params.generatedPassword && entryType === 'login') {
      initialPayload.password = params.generatedPassword;
      isDirty = true;
    }
  }

  containerEl.innerHTML = '';
  const screen = document.createElement('div');
  screen.className = 'screen';

  // 1. Header
  const header = document.createElement('header');
  header.className = 'app-header';
  header.innerHTML = `
    <div style="display: flex; align-items: center; gap: var(--space-2);">
      <button type="button" class="btn-icon back-btn" title="Back">
        ${getIcon('arrowLeft', { size: 20 })}
      </button>
      <span class="header-title">${isCreate ? `New ${capitalize(entryType)}` : escapeHtml(initialPayload.title || 'Entry Details')}</span>
    </div>
    ${!isCreate ? `
      <button type="button" class="btn-icon delete-btn" title="Delete entry" style="color: var(--color-danger);">
        ${getIcon('trash', { size: 20 })}
      </button>
    ` : ''}
  `;
  screen.appendChild(header);

  // 2. Content Form
  const content = document.createElement('div');
  content.className = 'screen-container';

  const form = document.createElement('form');
  form.className = 'entry-form';
  form.setAttribute('novalidate', 'true');
  form.style.display = 'flex';
  form.style.flexDirection = 'column';
  form.style.gap = 'var(--space-4)';
  form.style.paddingBottom = 'var(--space-8)';

  // Build type-specific form HTML
  form.innerHTML = renderFormFields(entryType, initialPayload, currentRecord, categories, isCreate);
  content.appendChild(form);
  screen.appendChild(content);
  containerEl.appendChild(screen);

  // Setup Form Behaviors & Listeners
  setupFormListeners(form, screen, initialPayload, entryType, isCreate, entryId, currentRecord, navigate, categories, () => {
    isDirty = true;
  });

  // Back Navigation & Unsaved Changes Guard
  header.querySelector('.back-btn').addEventListener('click', async () => {
    if (isDirty) {
      const confirmDiscard = await showConfirmModal({
        title: 'Discard Unsaved Changes?',
        message: 'You have unsaved modifications to this entry. Are you sure you want to discard them?',
        confirmText: 'Discard Changes',
        cancelText: 'Keep Editing',
        isDanger: true,
      });
      if (!confirmDiscard) return;
    }
    navigate('vault-list');
  });

  // Delete Action
  const deleteBtn = header.querySelector('.delete-btn');
  if (deleteBtn) {
    deleteBtn.addEventListener('click', async () => {
      const confirmDelete = await showConfirmModal({
        title: 'Delete Entry?',
        message: `Are you sure you want to delete "${initialPayload.title || 'this entry'}"? This action cannot be undone.`,
        confirmText: 'Delete Permanently',
        cancelText: 'Cancel',
        isDanger: true,
      });

      if (confirmDelete) {
        await deleteEntry(entryId);
        removeIndexEntry(entryId);
        deleteCredentialFromNative(entryId).catch(() => {});
        showToast('Entry deleted', 'success');
        navigate('vault-list');
      }
    });
  }

  // Track dirty state on any input change
  form.addEventListener('input', () => {
    isDirty = true;
  });
}

function getDefaultPayload(type) {
  if (type === 'login') return { title: '', url: '', username: '', password: '', androidPackage: '', notes: '' };
  if (type === 'card') return { title: '', cardholderName: '', cardNumber: '', expMonth: '', expYear: '', cvv: '', pin: '', notes: '' };
  if (type === 'note') return { title: '', content: '' };
  if (type === 'identity') return { title: '', firstName: '', lastName: '', email: '', phone: '', address1: '', address2: '', city: '', state: '', zip: '', country: '', notes: '' };
  return { title: '', notes: '' };
}

function renderFormFields(type, payload, record, categories, isCreate) {
  let fieldsHtml = '';

  // Common: Title (Required, custom inline error validation)
  fieldsHtml += `
    <div class="form-group-title">
      <div style="display: flex; justify-content: space-between; align-items: baseline; margin-bottom: var(--space-1);">
        <label class="field-label" style="margin-bottom: 0;">
          Title <span style="color: var(--color-danger); font-size: 13px;" title="Required">*</span>
        </label>
      </div>
      <input type="text" name="title" class="title-input-field" value="${escapeHtml(payload.title || '')}" placeholder="e.g. Google, Chase Bank, Server Note" autocomplete="off" />
      <div class="field-error-container title-error-container" style="display: none;">
        <span class="field-error-icon">${getIcon('alertTriangle', { size: 14 })}</span>
        <span class="field-error-text">Please enter a title for this entry</span>
      </div>
    </div>
  `;

  if (type === 'login') {
    const currentPkg = payload.androidPackage || detectPackageFromInput(payload.title || '', payload.url || '') || '';
    const appInfo = currentPkg ? getAppInfo(currentPkg) : null;
    const initialAppName = appInfo ? appInfo.name : (currentPkg ? getAppNameFromPackage(currentPkg) : '');
    const hasApp = Boolean(currentPkg);
    const appInitial = initialAppName ? initialAppName.charAt(0).toUpperCase() : '📱';
    const appLogoHtml = hasApp
      ? getAppLogoHtml(appInfo || { name: initialAppName, packageId: currentPkg, domain: appInfo?.domain, url: payload.url, title: payload.title }, 34, appInitial)
      : `<div style="width: 34px; height: 34px; border-radius: 8px; background: var(--bg-hover); color: var(--text-tertiary); display: flex; align-items: center; justify-content: center; font-weight: bold; font-size: 14px; flex-shrink: 0;">📱</div>`;

    fieldsHtml += `
      <div>
        <label class="field-label">Website URL</label>
        <div style="position: relative; display: flex; align-items: center;">
          <input type="text" name="url" value="${escapeHtml(payload.url || '')}" placeholder="https://example.com" />
          ${payload.url ? `
            <a href="${escapeHtml(payload.url)}" target="_blank" rel="noopener noreferrer" class="btn-icon" style="position: absolute; right: 4px;" title="Open website">
              ${getIcon('externalLink', { size: 18 })}
            </a>
          ` : ''}
        </div>
      </div>

      <!-- Android Application Auto-Link Card -->
      <div class="linked-app-section">
        <div style="display: flex; justify-content: space-between; align-items: center;">
          <label class="field-label" style="margin-bottom: 0; display: flex; align-items: center; gap: 6px;">
            ${getIcon('smartphone', { size: 15, color: 'var(--accent-primary)' })}
            Android Application
          </label>
          <span class="app-detect-badge" style="font-size: 10px; color: var(--color-success); font-weight: var(--weight-medium); display: ${hasApp ? 'inline-flex' : 'none'}; align-items: center; gap: 3px;">
            ${getIcon('check', { size: 12 })} Auto-Linked
          </span>
        </div>

        <!-- Hidden input to store technical package identifier for AutoFill engine -->
        <input type="hidden" name="androidPackage" value="${escapeHtml(currentPkg)}" />

        <div class="linked-app-card ${hasApp ? 'has-app' : ''}">
          <div class="linked-app-info" style="display: flex; align-items: center; gap: 10px; min-width: 0;">
            <div class="linked-app-icon" style="flex-shrink: 0; display: flex; align-items: center; justify-content: center;">
              ${appLogoHtml}
            </div>
            <div style="min-width: 0;">
              <div class="linked-app-name" style="font-size: var(--font-xs); font-weight: 600; color: ${hasApp ? 'var(--text-primary)' : 'var(--text-secondary)'}; text-overflow: ellipsis; overflow: hidden; white-space: nowrap;">
                ${hasApp ? escapeHtml(initialAppName) : 'No Android app linked'}
              </div>
              <div class="linked-app-status" style="font-size: 11px; color: var(--text-tertiary);">
                ${hasApp ? 'AutoFills logins inside this app' : 'Auto-detects as you type or pick from list'}
              </div>
            </div>
          </div>

          <div class="linked-app-actions" style="display: flex; align-items: center; gap: 6px; flex-shrink: 0;">
            <button type="button" class="btn btn-secondary select-app-btn" style="font-size: 11px; padding: 4px 10px; height: 28px;">
              ${hasApp ? 'Change' : 'Choose App'}
            </button>
            <button type="button" class="btn-icon unlink-app-btn" title="Unlink app" style="display: ${hasApp ? 'inline-flex' : 'none'}; color: var(--text-tertiary); width: 28px; height: 28px;">
              ${getIcon('x', { size: 14 })}
            </button>
          </div>
        </div>
      </div>

      <div>
        <label class="field-label">Username / Email</label>
        <div style="position: relative; display: flex; align-items: center;">
          <input type="text" name="username" value="${escapeHtml(payload.username || '')}" placeholder="username or email" />
          <button type="button" class="btn-icon copy-field-btn" data-copy-field="username" style="position: absolute; right: 4px;" title="Copy username">
            ${getIcon('copy', { size: 18 })}
          </button>
        </div>
      </div>

      <div>
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: var(--space-1);">
          <label class="field-label" style="margin-bottom: 0;">Password</label>
          <button type="button" class="generate-pw-link" style="color: var(--accent-primary); font-size: var(--font-xs); font-weight: var(--weight-semibold); cursor: pointer; display: flex; align-items: center; gap: 4px;">
            ${getIcon('key', { size: 14 })} Generate Strong Password
          </button>
        </div>
        <div style="position: relative; display: flex; align-items: center;">
          <input type="password" name="password" class="password-input-field" value="${escapeHtml(payload.password || '')}" placeholder="••••••••••••" />
          <div style="position: absolute; right: 4px; display: flex;">
            <button type="button" class="btn-icon toggle-password-visibility" title="Show/hide password">
              ${getIcon('eye', { size: 18 })}
            </button>
            <button type="button" class="btn-icon copy-field-btn" data-copy-field="password" title="Copy password">
              ${getIcon('copy', { size: 18 })}
            </button>
          </div>
        </div>
        <div class="pw-strength-container" style="margin-top: var(--space-1);"></div>
      </div>
    `;
  } else if (type === 'card') {
    fieldsHtml += `
      <div>
        <label class="field-label">Cardholder Name</label>
        <input type="text" name="cardholderName" value="${escapeHtml(payload.cardholderName || '')}" placeholder="Full Name on Card" />
      </div>

      <div>
        <label class="field-label">Card Number</label>
        <div style="position: relative; display: flex; align-items: center;">
          <input type="password" name="cardNumber" class="card-number-input" value="${escapeHtml(payload.cardNumber || '')}" placeholder="•••• •••• •••• ••••" inputmode="numeric" />
          <div style="position: absolute; right: 4px; display: flex;">
            <button type="button" class="btn-icon toggle-card-num" title="Show/hide card number">
              ${getIcon('eye', { size: 18 })}
            </button>
            <button type="button" class="btn-icon copy-field-btn" data-copy-field="cardNumber" title="Copy card number">
              ${getIcon('copy', { size: 18 })}
            </button>
          </div>
        </div>
      </div>

      <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: var(--space-3);">
        <div>
          <label class="field-label">Exp Month</label>
          <input type="text" name="expMonth" value="${escapeHtml(payload.expMonth || '')}" placeholder="MM" maxlength="2" inputmode="numeric" />
        </div>
        <div>
          <label class="field-label">Exp Year</label>
          <input type="text" name="expYear" value="${escapeHtml(payload.expYear || '')}" placeholder="YYYY" maxlength="4" inputmode="numeric" />
        </div>
        <div>
          <label class="field-label">CVV</label>
          <div style="position: relative; display: flex; align-items: center;">
            <input type="password" name="cvv" class="cvv-input" value="${escapeHtml(payload.cvv || '')}" placeholder="•••" maxlength="4" inputmode="numeric" />
            <button type="button" class="btn-icon toggle-cvv" style="position: absolute; right: 2px;" title="Show/hide CVV">
              ${getIcon('eye', { size: 16 })}
            </button>
          </div>
        </div>
      </div>

      <div>
        <label class="field-label">Card PIN (Optional)</label>
        <div style="position: relative; display: flex; align-items: center;">
          <input type="password" name="pin" class="pin-input" value="${escapeHtml(payload.pin || '')}" placeholder="••••" maxlength="6" inputmode="numeric" />
          <button type="button" class="btn-icon toggle-pin" style="position: absolute; right: 4px;" title="Show/hide PIN">
            ${getIcon('eye', { size: 18 })}
          </button>
        </div>
      </div>
    `;
  } else if (type === 'note') {
    fieldsHtml += `
      <div>
        <label class="field-label">Secure Note Content</label>
        <textarea name="content" rows="10" placeholder="Type your encrypted note here..." style="resize: vertical; min-height: 180px;">${escapeHtml(payload.content || '')}</textarea>
      </div>
    `;
  } else if (type === 'identity') {
    fieldsHtml += `
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: var(--space-3);">
        <div>
          <label class="field-label">First Name</label>
          <input type="text" name="firstName" value="${escapeHtml(payload.firstName || '')}" placeholder="First" />
        </div>
        <div>
          <label class="field-label">Last Name</label>
          <input type="text" name="lastName" value="${escapeHtml(payload.lastName || '')}" placeholder="Last" />
        </div>
      </div>

      <div>
        <label class="field-label">Email Address</label>
        <input type="email" name="email" value="${escapeHtml(payload.email || '')}" placeholder="email@domain.com" />
      </div>

      <div>
        <label class="field-label">Phone Number</label>
        <input type="tel" name="phone" value="${escapeHtml(payload.phone || '')}" placeholder="+1 (555) 000-0000" />
      </div>

      <div>
        <label class="field-label">Address Line 1</label>
        <input type="text" name="address1" value="${escapeHtml(payload.address1 || '')}" placeholder="Street address" />
      </div>

      <div style="display: grid; grid-template-columns: 2fr 1fr 1fr; gap: var(--space-3);">
        <div>
          <label class="field-label">City</label>
          <input type="text" name="city" value="${escapeHtml(payload.city || '')}" placeholder="City" />
        </div>
        <div>
          <label class="field-label">State</label>
          <input type="text" name="state" value="${escapeHtml(payload.state || '')}" placeholder="State" />
        </div>
        <div>
          <label class="field-label">ZIP Code</label>
          <input type="text" name="zip" value="${escapeHtml(payload.zip || '')}" placeholder="ZIP" />
        </div>
      </div>
    `;
  }

  // Common: Notes
  if (type !== 'note') {
    fieldsHtml += `
      <div>
        <label class="field-label">Notes</label>
        <textarea name="notes" rows="3" placeholder="Additional notes or recovery codes..." style="resize: vertical;">${escapeHtml(payload.notes || '')}</textarea>
      </div>
    `;
  }

  // Common: Category & Favorite
  const isFav = record?.isFavorite ?? payload.isFavorite ?? false;

  fieldsHtml += `
    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: var(--space-3); align-items: start;">
      <div>
        <label class="field-label">Category</label>
        <div class="category-picker-mount"></div>
      </div>
      <div>
        <label class="field-label">&nbsp;</label>
        <label style="display: flex; align-items: center; gap: var(--space-2); height: 44px; cursor: pointer; padding: 0 var(--space-2); background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: var(--radius-md);">
          <input type="checkbox" name="isFavorite" ${isFav ? 'checked' : ''} style="width: 18px; height: 18px; accent-color: var(--color-warning);" />
          <span style="font-size: var(--font-sm); font-weight: var(--weight-medium); display: flex; align-items: center; gap: 4px;">${getIcon('star', { size: 14, color: 'var(--color-warning)' })} Favorite</span>
        </label>
      </div>
    </div>

    <button type="submit" class="btn btn-primary save-entry-btn" style="width: 100%; margin-top: var(--space-4);">
      ${isCreate ? 'Save Entry to Vault' : 'Save Changes'}
    </button>
  `;

  return fieldsHtml;
}

function setupFormListeners(form, screen, initialPayload, type, isCreate, entryId, currentRecord, navigate, categories, onDirty) {
  // Custom Category Picker Mount
  const catMount = form.querySelector('.category-picker-mount');
  if (catMount) {
    const selectedCategory = currentRecord?.category || initialPayload.category || 'cat-personal';
    const picker = createCategoryPicker({
      selectedCategoryId: selectedCategory,
      categories,
      onChange: () => {
        if (onDirty) onDirty();
      },
    });
    catMount.appendChild(picker);
  }

  // Password Generator Modal (In-place generation to avoid losing typed fields)
  const genLink = form.querySelector('.generate-pw-link');
  if (genLink) {
    genLink.addEventListener('click', (e) => {
      e.preventDefault();
      showPasswordGeneratorModal({
        currentPassword: pwInput?.value || '',
        onSelect: (newPw) => {
          if (pwInput) {
            pwInput.value = newPw;
            pwInput.type = 'text'; // temporarily reveal
            if (togglePw) {
              togglePw.innerHTML = getIcon('eyeOff', { size: 18 });
            }
            renderStrengthMeter(strengthContainer, newPw);
            pwInput.classList.remove('field-highlight-success');
            void pwInput.offsetWidth;
            pwInput.classList.add('field-highlight-success');
            setTimeout(() => {
              if (pwInput) pwInput.type = 'password';
              if (togglePw) togglePw.innerHTML = getIcon('eye', { size: 18 });
            }, 2500);
            if (onDirty) onDirty();
            showToast('Strong password applied!', 'success');
          }
        },
      });
    });
  }

  // Android Application Linking & Smart Auto-Detection
  const pkgInput = form.querySelector('input[name="androidPackage"]');
  const titleInput = form.querySelector('input[name="title"]');
  const urlInput = form.querySelector('input[name="url"]');
  const linkedCard = form.querySelector('.linked-app-card');
  const appIconEl = form.querySelector('.linked-app-icon');
  const appNameEl = form.querySelector('.linked-app-name');
  const appStatusEl = form.querySelector('.linked-app-status');
  const selectAppBtn = form.querySelector('.select-app-btn');
  const unlinkAppBtn = form.querySelector('.unlink-app-btn');
  const detectBadge = form.querySelector('.app-detect-badge');

  let manuallySelected = Boolean(initialPayload?.androidPackage);

  function updateLinkedCard(appName, packageId, isManual = false) {
    if (!pkgInput || !linkedCard) return;
    if (packageId) {
      pkgInput.value = packageId;
      linkedCard.classList.add('has-app');
      linkedCard.classList.remove('linked-card-pulse');
      // Trigger subtle pulse animation so the user immediately notices the change
      void linkedCard.offsetWidth;
      linkedCard.classList.add('linked-card-pulse');

      if (appIconEl) {
        const appInfo = getAppInfo(packageId);
        const logoHtml = getAppLogoHtml(appInfo || { name: appName, packageId, domain: appInfo?.domain }, 34, appName ? appName.charAt(0).toUpperCase() : '📱');
        appIconEl.innerHTML = logoHtml;
        appIconEl.style.background = 'transparent';
        appIconEl.style.padding = '0';
      }
      if (appNameEl) {
        appNameEl.textContent = appName || 'Linked Application';
        appNameEl.style.color = 'var(--text-primary)';
      }
      if (appStatusEl) {
        appStatusEl.textContent = 'AutoFills logins inside this app';
      }
      if (selectAppBtn) selectAppBtn.textContent = 'Change';
      if (unlinkAppBtn) unlinkAppBtn.style.display = 'inline-flex';
      if (detectBadge) detectBadge.style.display = 'inline-flex';
    } else {
      pkgInput.value = '';
      linkedCard.classList.remove('has-app');
      linkedCard.classList.remove('linked-card-pulse');
      if (appIconEl) {
        appIconEl.innerHTML = `<div style="width: 34px; height: 34px; border-radius: 8px; background: var(--bg-hover); color: var(--text-tertiary); display: flex; align-items: center; justify-content: center; font-weight: bold; font-size: 14px; flex-shrink: 0;">📱</div>`;
        appIconEl.style.background = 'transparent';
        appIconEl.style.padding = '0';
      }
      if (appNameEl) {
        appNameEl.textContent = 'No Android app linked';
        appNameEl.style.color = 'var(--text-secondary)';
      }
      if (appStatusEl) {
        appStatusEl.textContent = 'Auto-detects as you type or pick from list';
      }
      if (selectAppBtn) selectAppBtn.textContent = 'Choose App';
      if (unlinkAppBtn) unlinkAppBtn.style.display = 'none';
      if (detectBadge) detectBadge.style.display = 'none';
    }
    if (isManual) manuallySelected = true;
    if (onDirty) onDirty();
  }

  // Real-time Auto-Detection on Title / URL typing
  const runAutoDetect = () => {
    if (manuallySelected && pkgInput?.value) return; // respect manual user choice
    const titleVal = titleInput?.value || '';
    const urlVal = urlInput?.value || '';
    const detectedPkg = detectPackageFromInput(titleVal, urlVal);
    if (detectedPkg) {
      const info = getAppInfo(detectedPkg);
      const name = info ? info.name : getAppNameFromPackage(detectedPkg);
      updateLinkedCard(name, detectedPkg, false);
    } else if (!manuallySelected) {
      updateLinkedCard('', '', false);
    }
  };

  const titleErrorContainer = form.querySelector('.title-error-container');
  if (titleInput) {
    titleInput.addEventListener('input', () => {
      runAutoDetect();
      if (titleInput.value.trim().length > 0) {
        titleInput.classList.remove('input-error', 'input-error-shake');
        if (titleErrorContainer) titleErrorContainer.style.display = 'none';
      }
    });
  }
  if (urlInput) {
    urlInput.addEventListener('input', runAutoDetect);
  }

  // Open friendly app picker modal
  const openPicker = () => {
    showAppPickerModal({
      selectedPackageId: pkgInput?.value || '',
      onSelect: (selectedApp) => {
        updateLinkedCard(selectedApp.name, selectedApp.packageId, true);
        if (titleInput && !titleInput.value) {
          titleInput.value = selectedApp.name;
        }
        if (urlInput && !urlInput.value && selectedApp.domain) {
          urlInput.value = `https://${selectedApp.domain}`;
        }
      },
    });
  };

  if (selectAppBtn) {
    selectAppBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      openPicker();
    });
  }

  // Also make the info area clickable to open the picker
  const infoEl = linkedCard?.querySelector('.linked-app-info');
  if (infoEl) {
    infoEl.style.cursor = 'pointer';
    infoEl.addEventListener('click', openPicker);
  }

  // Unlink button
  if (unlinkAppBtn) {
    unlinkAppBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      manuallySelected = false;
      updateLinkedCard('', '', false);
      showToast('App unlinked', 'info');
    });
  }

  // Password Visibility Toggle
  const pwInput = form.querySelector('.password-input-field');
  const togglePw = form.querySelector('.toggle-password-visibility');
  const strengthContainer = form.querySelector('.pw-strength-container');

  if (pwInput && togglePw) {
    let visible = false;
    togglePw.addEventListener('click', () => {
      visible = !visible;
      pwInput.type = visible ? 'text' : 'password';
      togglePw.innerHTML = getIcon(visible ? 'eyeOff' : 'eye', { size: 18 });
    });

    pwInput.addEventListener('input', () => {
      renderStrengthMeter(strengthContainer, pwInput.value);
    });

    if (pwInput.value) {
      renderStrengthMeter(strengthContainer, pwInput.value);
    }
  }

  // Card Number Visibility & Smart Formatting
  setupVisibilityToggle(form, '.card-number-input', '.toggle-card-num');
  setupVisibilityToggle(form, '.cvv-input', '.toggle-cvv');
  setupVisibilityToggle(form, '.pin-input', '.toggle-pin');

  if (type === 'card') {
    const cardNumInput = form.querySelector('.card-number-input');
    if (cardNumInput) {
      cardNumInput.addEventListener('input', () => {
        const raw = cardNumInput.value.replace(/\D/g, '').substring(0, 19);
        cardNumInput.value = raw.replace(/(\d{4})(?=\d)/g, '$1 ');
      });
    }

    const expMonthInput = form.querySelector('input[name="expMonth"]');
    if (expMonthInput) {
      expMonthInput.addEventListener('input', () => {
        let val = expMonthInput.value.replace(/\D/g, '').substring(0, 2);
        if (val.length === 2) {
          const num = parseInt(val, 10);
          if (num > 12) val = '12';
          if (num === 0) val = '01';
        }
        expMonthInput.value = val;
      });
    }

    const expYearInput = form.querySelector('input[name="expYear"]');
    if (expYearInput) {
      expYearInput.addEventListener('input', () => {
        expYearInput.value = expYearInput.value.replace(/\D/g, '').substring(0, 4);
      });
    }

    const cvvInput = form.querySelector('.cvv-input');
    if (cvvInput) {
      cvvInput.addEventListener('input', () => {
        cvvInput.value = cvvInput.value.replace(/\D/g, '').substring(0, 4);
      });
    }

    const pinInput = form.querySelector('.pin-input');
    if (pinInput) {
      pinInput.addEventListener('input', () => {
        pinInput.value = pinInput.value.replace(/\D/g, '').substring(0, 6);
      });
    }
  }

  // Copy Buttons on Fields
  form.querySelectorAll('.copy-field-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const fieldName = btn.dataset.copyField;
      const input = form.querySelector(`[name="${fieldName}"]`);
      if (input && input.value) {
        const res = await copySensitiveText(input.value);
        if (res && res.clearSeconds > 0) {
          showToast(`${capitalize(fieldName)} copied (auto-clears in ${res.clearSeconds}s)`, 'success');
        } else {
          showToast(`${capitalize(fieldName)} copied to clipboard`, 'success');
        }
      }
    });
  });

  // Form Submit (Save Entry)
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const formData = new FormData(form);

    const title = formData.get('title')?.toString().trim() || '';
    if (!title) {
      if (titleInput) {
        titleInput.classList.add('input-error');
        titleInput.classList.remove('input-error-shake');
        void titleInput.offsetWidth;
        titleInput.classList.add('input-error-shake');
        titleInput.focus();
        titleInput.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
      if (titleErrorContainer) {
        titleErrorContainer.style.display = 'flex';
      }
      showToast('Please enter a title for this entry', 'error');
      return;
    }

    const category = formData.get('category')?.toString() || 'cat-personal';
    const isFavorite = formData.get('isFavorite') === 'on';

    let payloadObj = { title };

    if (type === 'login') {
      payloadObj = {
        title,
        url: formData.get('url')?.toString().trim() || '',
        username: formData.get('username')?.toString().trim() || '',
        password: formData.get('password')?.toString() || '',
        androidPackage: formData.get('androidPackage')?.toString().trim() || '',
        notes: formData.get('notes')?.toString() || '',
      };
    } else if (type === 'card') {
      payloadObj = {
        title,
        cardholderName: formData.get('cardholderName')?.toString().trim() || '',
        cardNumber: formData.get('cardNumber')?.toString().replace(/\s+/g, '') || '',
        expMonth: formData.get('expMonth')?.toString().trim() || '',
        expYear: formData.get('expYear')?.toString().trim() || '',
        cvv: formData.get('cvv')?.toString().trim() || '',
        pin: formData.get('pin')?.toString().trim() || '',
        notes: formData.get('notes')?.toString() || '',
      };
    } else if (type === 'note') {
      payloadObj = {
        title,
        content: formData.get('content')?.toString() || '',
      };
    } else if (type === 'identity') {
      payloadObj = {
        title,
        firstName: formData.get('firstName')?.toString().trim() || '',
        lastName: formData.get('lastName')?.toString().trim() || '',
        email: formData.get('email')?.toString().trim() || '',
        phone: formData.get('phone')?.toString().trim() || '',
        address1: formData.get('address1')?.toString().trim() || '',
        city: formData.get('city')?.toString().trim() || '',
        state: formData.get('state')?.toString().trim() || '',
        zip: formData.get('zip')?.toString().trim() || '',
        notes: formData.get('notes')?.toString() || '',
      };
    }

    const saveBtn = form.querySelector('.save-entry-btn');
    saveBtn.disabled = true;
    saveBtn.textContent = 'Encrypting & Saving...';

    try {
      const vek = getActiveVEK();
      const { iv, ciphertext } = await encryptEntry(payloadObj, vek, entryId, type);

      await saveEntry({
        id: entryId,
        type,
        iv,
        ciphertext,
        category,
        androidPackage: payloadObj.androidPackage || '',
        isFavorite,
        createdAt: currentRecord?.createdAt || Date.now(),
      });

      updateIndexEntry(entryId, type, category, isFavorite, payloadObj);

      if (type === 'login') {
        syncCredentialToNative({
          id: entryId,
          title: payloadObj.title,
          username: payloadObj.username,
          password: payloadObj.password,
          packageId: payloadObj.androidPackage,
          domain: payloadObj.url,
          appName: payloadObj.title,
        }).catch(() => {});
      }

      showToast(isCreate ? 'Entry saved to vault' : 'Changes saved', 'success');
      navigate('vault-list');
    } catch (err) {
      showToast(err.message || 'Failed to save entry', 'error');
      saveBtn.disabled = false;
      saveBtn.textContent = isCreate ? 'Save Entry to Vault' : 'Save Changes';
    }
  });
}

function setupVisibilityToggle(container, inputSelector, toggleSelector) {
  const input = container.querySelector(inputSelector);
  const toggle = container.querySelector(toggleSelector);
  if (!input || !toggle) return;

  let visible = false;
  toggle.addEventListener('click', () => {
    visible = !visible;
    input.type = visible ? 'text' : 'password';
    toggle.innerHTML = getIcon(visible ? 'eyeOff' : 'eye', { size: 18 });
  });
}

function capitalize(s) {
  return (s || '').charAt(0).toUpperCase() + (s || '').slice(1);
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}
