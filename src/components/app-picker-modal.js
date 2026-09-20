/**
 * VaultGuard — Android Application Picker Modal (app-picker-modal.js)
 * 
 * Provides a user-friendly, responsive app selector so users can link their credentials
 * to ANY Android application (preset or custom) with instant visual feedback.
 */

import { getIcon } from './icons.js';
import { KNOWN_APP_PACKAGES, detectPackageFromInput } from '../services/autofill.js';
import { showToast } from './toast.js';
import { getAppLogoHtml } from './brand-logos.js';

/**
 * Opens a modal for selecting or linking an Android application.
 * 
 * @param {object} options
 * @param {string} [options.selectedPackageId]
 * @param {(app: { packageId: string, name: string, domain?: string, icon?: string, defaultCategory?: string }) => void} options.onSelect
 */
export function showAppPickerModal(options = {}) {
  const { selectedPackageId = '', onSelect } = options;

  const existing = document.getElementById('vaultguard-app-picker-modal');
  if (existing) existing.remove();

  const modal = document.createElement('div');
  modal.id = 'vaultguard-app-picker-modal';
  modal.className = 'modal-overlay app-picker-overlay';

  let currentCategory = 'all';
  let searchQuery = '';

  modal.innerHTML = `
    <div class="modal-dialog app-picker-modal-dialog" role="dialog" aria-modal="true">
      <div class="app-picker-sheet-handle"></div>

      <div class="modal-header app-picker-header">
        <div style="min-width: 0;">
          <div style="font-weight: var(--weight-bold); font-size: var(--font-base); display: flex; align-items: center; gap: 8px;">
            ${getIcon('smartphone', { size: 18, color: 'var(--accent-primary)' })}
            <span>Link Android Application</span>
          </div>
          <div style="font-size: 11px; color: var(--text-tertiary); margin-top: 2px;">
            Enables automatic 1-tap AutoFill when opening this app
          </div>
        </div>
        <button type="button" class="btn-icon app-picker-close-btn" title="Close" aria-label="Close">
          ${getIcon('x', { size: 18 })}
        </button>
      </div>

      <div class="app-picker-controls">
        <!-- Search Input Bar with Clear Button -->
        <div class="app-picker-search-wrapper">
          <span class="app-picker-search-icon">
            ${getIcon('search', { size: 16 })}
          </span>
          <input 
            type="text" 
            class="app-picker-search-input" 
            placeholder="Search apps (e.g. Instagram, Netflix, Uber)..." 
            autocomplete="off"
            autocorrect="off"
            autocapitalize="off"
            spellcheck="false"
          />
          <button type="button" class="app-picker-search-clear" title="Clear search" aria-label="Clear search" style="display: none;">
            ${getIcon('x', { size: 14 })}
          </button>
        </div>

        <!-- Category Filter Pills (Single horizontal scroll row) -->
        <div class="app-picker-category-row">
          <button type="button" class="app-cat-pill active" data-cat="all">All Apps</button>
          <button type="button" class="app-cat-pill" data-cat="cat-work">Work & Freelance</button>
          <button type="button" class="app-cat-pill" data-cat="cat-social">Social</button>
          <button type="button" class="app-cat-pill" data-cat="cat-finance">Finance & Crypto</button>
          <button type="button" class="app-cat-pill" data-cat="cat-shopping">Shopping</button>
          <button type="button" class="app-cat-pill" data-cat="cat-personal">Media & Video</button>
          <button type="button" class="app-cat-pill" data-cat="cat-email">Email</button>
        </div>
      </div>

      <!-- Apps list: flex 1, smooth scroll, zero nested scroll fighting -->
      <div class="app-picker-apps-list"></div>

      <div class="app-picker-footer-hint">
        ${getIcon('shieldCheck', { size: 13, color: 'var(--color-success)' })}
        <span>Click any app above or type a name to link</span>
      </div>
    </div>
  `;

  document.body.appendChild(modal);

  const searchInput = modal.querySelector('.app-picker-search-input');
  const searchClearBtn = modal.querySelector('.app-picker-search-clear');
  const catRow = modal.querySelector('.app-picker-category-row');
  const footerHint = modal.querySelector('.app-picker-footer-hint');
  const appsListEl = modal.querySelector('.app-picker-apps-list');
  const catPills = modal.querySelectorAll('.app-cat-pill');

  let isClosing = false;
  const closeModal = () => {
    if (isClosing) return;
    isClosing = true;
    document.removeEventListener('keydown', handleEsc);
    modal.remove();
  };

  const handleEsc = (e) => {
    if (e.key === 'Escape') closeModal();
  };
  document.addEventListener('keydown', handleEsc);

  function handleAppSelection(app, targetElement) {
    if (isClosing) return;

    // 1. Immediate in-modal visual feedback
    if (targetElement) {
      targetElement.classList.add('selected');
      targetElement.style.borderColor = 'var(--color-success)';
      targetElement.style.background = 'rgba(34, 197, 94, 0.12)';
      const actionEl = targetElement.querySelector('.app-picker-action');
      if (actionEl) {
        actionEl.innerHTML = `
          <span style="color: var(--color-success); font-weight: 700; font-size: 11px; display: inline-flex; align-items: center; gap: 4px; padding: 4px 10px; border-radius: var(--radius-full); background: rgba(34, 197, 94, 0.15); border: 1px solid var(--color-success);">
            ${getIcon('check', { size: 14, color: 'var(--color-success)' })} Linked!
          </span>
        `;
      }
    }

    // 2. High-visibility Toast Notification
    showToast(`Linked to ${app.name} for Android AutoFill`, 'success');

    // 3. Safe callback execution
    try {
      if (onSelect) {
        onSelect(app);
      }
    } catch (err) {
      console.error('[VaultGuard] Error executing onSelect callback:', err);
    }

    // 4. Smooth close with micro-delay so user sees the feedback
    setTimeout(() => {
      closeModal();
    }, 130);
  }

  function renderApps() {
    appsListEl.innerHTML = '';
    const rawQuery = searchQuery.trim();
    const q = rawQuery.toLowerCase();

    // Toggle clear button
    if (searchClearBtn) {
      searchClearBtn.style.display = rawQuery.length > 0 ? 'flex' : 'none';
    }

    // When searching, hide category row and footer hint to maximize space for results
    if (catRow) {
      if (rawQuery.length > 0) {
        catRow.classList.add('hidden-during-search');
        footerHint.classList.add('hidden-during-search');
      } else {
        catRow.classList.remove('hidden-during-search');
        footerHint.classList.remove('hidden-during-search');
      }
    }

    // Filter presets
    let filtered = KNOWN_APP_PACKAGES.filter((app) => {
      // If not searching, respect the selected category pill
      if (!q && currentCategory !== 'all' && app.defaultCategory !== currentCategory) {
        return false;
      }
      if (q) {
        const matchName = app.name.toLowerCase().includes(q);
        const matchDomain = (app.domain || '').toLowerCase().includes(q);
        const matchPkg = app.packageId.toLowerCase().includes(q);
        const matchKeywords = (app.keywords || []).some((k) => k.toLowerCase().includes(q) || q.includes(k.toLowerCase()));
        return matchName || matchDomain || matchPkg || matchKeywords;
      }
      return true;
    });

    // If searching, prioritize exact matches first, then prefix matches
    if (q) {
      filtered.sort((a, b) => {
        const aName = a.name.toLowerCase();
        const bName = b.name.toLowerCase();
        if (aName === q && bName !== q) return -1;
        if (bName === q && aName !== q) return 1;
        if (aName.startsWith(q) && !bName.startsWith(q)) return -1;
        if (bName.startsWith(q) && !aName.startsWith(q)) return 1;
        return aName.localeCompare(bName);
      });
    }

    const hasExactPresetMatch = q && filtered.some((a) => a.name.toLowerCase() === q);

    // Render presets
    filtered.forEach((app) => {
      const isSelected = selectedPackageId && selectedPackageId.toLowerCase() === app.packageId.toLowerCase();
      const itemEl = document.createElement('div');
      itemEl.className = `app-picker-item ${isSelected ? 'selected' : ''}`;
      itemEl.setAttribute('role', 'button');
      itemEl.setAttribute('tabindex', '0');
      itemEl.setAttribute('aria-label', `Select ${app.name}`);
      itemEl.style.cssText = `
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        padding: 10px 14px;
        border-radius: var(--radius-md);
        background: ${isSelected ? 'var(--accent-glow)' : 'var(--bg-elevated)'};
        border: 1px solid ${isSelected ? 'var(--accent-primary)' : 'var(--border-subtle)'};
        cursor: pointer;
        user-select: none;
        flex-shrink: 0;
      `;

      itemEl.innerHTML = `
        <div class="app-picker-item-left" style="display: flex; align-items: center; gap: 12px; min-width: 0; flex: 1; pointer-events: none;">
          ${getAppLogoHtml(app, 36)}
          <div style="min-width: 0;">
            <div style="font-weight: 600; font-size: var(--font-xs); color: var(--text-primary);">${escapeHtml(app.name)}</div>
            <div style="font-size: 11px; color: var(--text-tertiary);">${escapeHtml(app.domain || 'Android App')}</div>
          </div>
        </div>
        <div class="app-picker-action" style="flex-shrink: 0; margin-left: auto; pointer-events: none;">
          ${isSelected ? `
            <span style="color: var(--color-success); display: flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 4px 10px; border-radius: var(--radius-full); background: rgba(34, 197, 94, 0.12); border: 1px solid rgba(34, 197, 94, 0.3);">
              ${getIcon('check', { size: 14 })} Linked
            </span>
          ` : `
            <span class="btn-select-pill" style="color: var(--text-secondary); font-size: 11px; font-weight: 600; padding: 4px 12px; border-radius: var(--radius-full); background: var(--bg-surface); border: 1px solid var(--border-subtle); display: inline-block;">
              Select
            </span>
          `}
        </div>
      `;

      const onAppClick = () => {
        handleAppSelection(app, itemEl);
      };

      itemEl.addEventListener('click', onAppClick);
      itemEl.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onAppClick();
        }
      });

      appsListEl.appendChild(itemEl);
    });

    // Dynamic Quick-Link Card for custom apps:
    // Only show if user has typed a query and there is no exact preset match (or filtered list is empty)
    if (q && !hasExactPresetMatch) {
      const cleanSanitized = q.replace(/[^a-z0-9]/g, '');
      const derivedPkg = detectPackageFromInput(rawQuery, '') || `com.${cleanSanitized || 'app'}.${cleanSanitized || 'app'}`;
      const derivedDomain = cleanSanitized ? `${cleanSanitized}.com` : '';
      const displayName = rawQuery;

      const quickCard = document.createElement('div');
      quickCard.className = 'app-picker-quick-link';
      quickCard.setAttribute('role', 'button');
      quickCard.setAttribute('tabindex', '0');
      quickCard.setAttribute('aria-label', `Link ${displayName}`);
      quickCard.style.cssText = `
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        padding: 10px 14px;
        border-radius: var(--radius-md);
        background: var(--accent-glow);
        border: 1px dashed var(--accent-primary);
        cursor: pointer;
        flex-shrink: 0;
      `;
      quickCard.innerHTML = `
        <div style="display: flex; align-items: center; gap: 10px; min-width: 0; flex: 1;">
          <div class="app-picker-quick-link-icon">${getIcon('plus', { size: 18, color: '#ffffff' })}</div>
          <div style="min-width: 0;">
            <div style="font-weight: 700; font-size: var(--font-xs); color: var(--text-primary); display: flex; align-items: center; gap: 6px;">
              <span>Link "${escapeHtml(displayName)}"</span>
              <span style="font-size: 10px; font-weight: 600; padding: 1px 6px; border-radius: 4px; background: var(--bg-surface); color: var(--accent-primary); border: 1px solid var(--border-default);">Custom App</span>
            </div>
            <div style="font-size: 10.5px; color: var(--text-secondary); margin-top: 1px;">
              AutoFill mapped to ${escapeHtml(derivedPkg)}
            </div>
          </div>
        </div>
        <div class="app-picker-action" style="flex-shrink: 0; margin-left: auto;">
          <button type="button" class="btn btn-primary" style="font-size: 11px; padding: 4px 12px; height: 28px; white-space: nowrap; flex-shrink: 0; pointer-events: none;">
            Link Now
          </button>
        </div>
      `;

      const onQuickSelect = () => {
        handleAppSelection({
          packageId: derivedPkg,
          name: displayName,
          domain: derivedDomain,
          defaultCategory: 'cat-work',
        }, quickCard);
      };

      quickCard.addEventListener('click', onQuickSelect);
      quickCard.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onQuickSelect();
        }
      });

      appsListEl.appendChild(quickCard);
    }

    if (filtered.length === 0 && !q) {
      appsListEl.innerHTML = `
        <div style="text-align: center; padding: var(--space-8) var(--space-3); color: var(--text-tertiary); font-size: var(--font-xs);">
          No preset apps found in this category. Type an app name above to link it!
        </div>
      `;
    }
  }

  // Event Listeners
  modal.querySelector('.app-picker-close-btn').addEventListener('click', closeModal);

  modal.addEventListener('click', (e) => {
    if (e.target === modal) closeModal();
  });

  searchInput.addEventListener('input', () => {
    searchQuery = searchInput.value;
    renderApps();
  });

  if (searchClearBtn) {
    searchClearBtn.addEventListener('click', () => {
      searchInput.value = '';
      searchQuery = '';
      renderApps();
      searchInput.focus();
    });
  }

  searchInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      const firstItem = appsListEl.querySelector('.app-picker-item');
      if (firstItem) {
        firstItem.click();
      } else {
        const firstQuickLink = appsListEl.querySelector('.app-picker-quick-link');
        if (firstQuickLink) firstQuickLink.click();
      }
    }
  });

  catPills.forEach((pill) => {
    pill.addEventListener('click', () => {
      catPills.forEach((p) => {
        p.classList.remove('active');
        p.style.background = 'var(--bg-elevated)';
        p.style.color = 'var(--text-secondary)';
        p.style.borderColor = 'var(--border-default)';
      });
      pill.classList.add('active');
      pill.style.background = 'var(--accent-glow)';
      pill.style.color = 'var(--accent-primary)';
      pill.style.borderColor = 'var(--accent-primary)';
      currentCategory = pill.dataset.cat;
      renderApps();
    });
  });

  // Initial render & focus
  renderApps();
  setTimeout(() => searchInput.focus(), 60);
}

function escapeHtml(s) {
  const div = document.createElement('div');
  div.textContent = s;
  return div.innerHTML;
}
