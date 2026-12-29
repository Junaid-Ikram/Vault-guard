/**
 * VaultGuard — Vault Entries List Screen (vault-list.js)
 */

import { getIcon } from '../components/icons.js';
import { queryIndex } from '../services/search.js';
import { lockVault, getActiveVEK, purgeDemoEntries } from '../services/vault.js';
import { createEntryCard } from '../components/entry-card.js';
import { createSearchBar } from '../components/search-bar.js';
import { createFAB } from '../components/fab.js';
import { copySensitiveText } from '../services/clipboard.js';
import { decryptEntry } from '../crypto/encryption.js';
import { getEntryById } from '../db/database.js';
import { getCategories, createCustomCategory } from '../services/category.js';
import { showCategoryModal } from '../components/modal.js';
import { showToast } from '../components/toast.js';
import { createSyncIndicator } from '../components/sync-indicator.js';
import { canAccessFeature, FEATURES } from '../services/subscription.js';
import { showPaywallModal } from '../components/paywall-modal.js';

/**
 * Renders the Vault List Screen.
 * 
 * @param {HTMLElement} containerEl 
 * @param {(screenId: string, params?: object) => void} navigate 
 * @param {object} [params] 
 */
export async function renderVaultList(containerEl, navigate, params = {}) {
  try {
    const vek = getActiveVEK();
    if (vek) {
      await purgeDemoEntries(vek);
    }
  } catch (e) {
    // vault might be locked
  }

  let currentTypeFilter = params.type || 'all';
  let currentCategoryFilter = params.category || 'all';
  let favoritesOnly = Boolean(params.favoritesOnly);
  let currentQuery = params.initialQuery || '';

  let categories = await getCategories();

  containerEl.innerHTML = '';
  const screen = document.createElement('div');
  screen.className = 'screen';

  // 1. Header
  const header = document.createElement('header');
  header.className = 'app-header';
  header.innerHTML = `
    <div class="header-title" style="display: flex; align-items: center; gap: var(--space-2, 8px);">
      <span>Vault Entries</span>
      <div id="vault-list-sync-indicator"></div>
    </div>
    <div style="display: flex; gap: var(--space-1); align-items: center;">
      <button type="button" class="btn-icon add-header-btn" title="Add item">
        ${getIcon('plus', { size: 20 })}
      </button>
      <button type="button" class="btn-icon lock-btn" title="Lock vault">
        ${getIcon('lock', { size: 20 })}
      </button>
    </div>
  `;

  const syncPill = createSyncIndicator({
    showLabel: false,
    onNavigateCloud: () => navigate('cloud-settings'),
  });
  header.querySelector('#vault-list-sync-indicator').appendChild(syncPill);

  screen.appendChild(header);

  header.querySelector('.add-header-btn').addEventListener('click', () => {
    navigate('entry-detail', { type: currentTypeFilter !== 'all' ? currentTypeFilter : 'login', mode: 'create' });
  });

  header.querySelector('.lock-btn').addEventListener('click', () => {
    lockVault();
    showToast('Vault locked', 'info');
    navigate('lock');
  });

  // 2. Content
  const content = document.createElement('div');
  content.className = 'screen-container';

  // Search Bar
  const searchBox = createSearchBar({
    placeholder: 'Search name, username, URL...',
    onSearch: (q) => {
      currentQuery = q;
      refreshList();
    },
  });
  if (currentQuery) {
    const input = searchBox.querySelector('input');
    if (input) input.value = currentQuery;
  }
  searchBox.style.marginBottom = 'var(--space-3)';
  content.appendChild(searchBox);

  // Filter Pills (Type & Favorites)
  const filterPillsContainer = document.createElement('div');
  filterPillsContainer.className = 'filter-pills-bar';

  const typePills = [
    { id: 'all', label: 'All' },
    { id: 'fav', label: 'Favorites' },
    { id: 'login', label: 'Logins' },
    { id: 'card', label: 'Cards' },
    { id: 'note', label: 'Notes' },
    { id: 'identity', label: 'Identity' },
  ];

  typePills.forEach((pill) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    const isActive = (pill.id === 'fav' && favoritesOnly) || (!favoritesOnly && currentTypeFilter === pill.id);
    btn.className = `filter-pill ${isActive ? 'active' : ''}`;
    btn.textContent = pill.label;

    btn.addEventListener('click', () => {
      filterPillsContainer.querySelectorAll('.filter-pill').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');

      if (pill.id === 'fav') {
        favoritesOnly = true;
        currentTypeFilter = 'all';
      } else {
        favoritesOnly = false;
        currentTypeFilter = pill.id;
      }
      refreshList();
    });

    filterPillsContainer.appendChild(btn);
  });

  content.appendChild(filterPillsContainer);

  // Category Filter Chips Bar
  const categoryChipsBar = document.createElement('div');
  categoryChipsBar.className = 'category-chips-bar';

  function renderCategoryChips() {
    categoryChipsBar.innerHTML = '';

    // "All Categories" chip
    const allChip = document.createElement('button');
    allChip.type = 'button';
    allChip.className = `category-chip ${currentCategoryFilter === 'all' ? 'active' : ''}`;
    allChip.innerHTML = `
      <span class="chip-icon">${getIcon('tag', { size: 13 })}</span>
      <span>All Categories</span>
    `;
    allChip.addEventListener('click', () => {
      currentCategoryFilter = 'all';
      renderCategoryChips();
      refreshList();
    });
    categoryChipsBar.appendChild(allChip);

    // Individual category chips
    categories.forEach((cat) => {
      const isSelected = currentCategoryFilter === cat.id;
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = `category-chip ${isSelected ? 'active' : ''}`;
      chip.dataset.id = cat.id;
      chip.innerHTML = `
        <span class="chip-dot" style="background-color: ${cat.color};"></span>
        <span class="chip-icon" style="color: ${cat.color};">${getIcon(cat.icon || 'tag', { size: 13 })}</span>
        <span>${escapeHtml(cat.name)}</span>
      `;

      chip.addEventListener('click', () => {
        currentCategoryFilter = isSelected ? 'all' : cat.id;
        renderCategoryChips();
        refreshList();
      });

      categoryChipsBar.appendChild(chip);
    });

    // "+ New" chip
    const addCatChip = document.createElement('button');
    addCatChip.type = 'button';
    addCatChip.className = 'category-chip chip-add-btn';
    addCatChip.innerHTML = `
      <span style="color: var(--accent-primary); display: flex;">${getIcon('plus', { size: 13 })}</span>
      <span>+ Category</span>
    `;
    addCatChip.addEventListener('click', async () => {
      if (!canAccessFeature(FEATURES.CUSTOM_CATEGORIES)) {
        showPaywallModal({
          feature: FEATURES.CUSTOM_CATEGORIES,
          reason: 'Creating custom categories is a VaultGuard Pro feature.',
          onUpgraded: async () => {
            categories = await getCategories(true);
            renderCategoryChips();
          }
        });
        return;
      }

      const modalResult = await showCategoryModal();
      if (modalResult) {
        try {
          const newCat = await createCustomCategory(modalResult);
          categories = await getCategories(true);
          currentCategoryFilter = newCat.id;
          renderCategoryChips();
          refreshList();
          showToast(`Category "${newCat.name}" created!`, 'success');
        } catch (err) {
          showToast('Failed to create category', 'error');
        }
      }
    });
    categoryChipsBar.appendChild(addCatChip);
  }

  renderCategoryChips();
  content.appendChild(categoryChipsBar);

  // List Container
  const listContainer = document.createElement('div');
  listContainer.className = 'entries-list-container';
  content.appendChild(listContainer);

  screen.appendChild(content);

  // FAB button
  const fab = createFAB(() => {
    navigate('entry-detail', { type: currentTypeFilter !== 'all' ? currentTypeFilter : 'login', mode: 'create' });
  });
  screen.appendChild(fab);

  containerEl.appendChild(screen);

  function refreshList() {
    listContainer.innerHTML = '';
    const items = queryIndex({
      query: currentQuery,
      type: currentTypeFilter,
      category: currentCategoryFilter,
      favoritesOnly: favoritesOnly,
    });

    if (items.length === 0) {
      listContainer.innerHTML = `
        <div style="text-align: center; padding: var(--space-10) var(--space-4); color: var(--text-tertiary);">
          <div style="margin-bottom: var(--space-2);">${getIcon('search', { size: 36, color: 'var(--text-tertiary)' })}</div>
          <p style="font-size: var(--font-base); font-weight: var(--weight-medium); color: var(--text-secondary);">No entries found</p>
          <p style="font-size: var(--font-xs); margin-top: var(--space-1);">Try adjusting your search or filters</p>
        </div>
      `;
      return;
    }

    // Recovery Banner for entries mapped to old master key
    const corruptedCount = items.filter((i) => i.isCorrupted).length;
    if (corruptedCount > 0) {
      const banner = document.createElement('div');
      banner.className = 'card';
      banner.style.cssText = 'background: rgba(239, 68, 68, 0.08); border: 1px solid rgba(239, 68, 68, 0.3); border-radius: 12px; padding: 12px; margin-bottom: 12px; display: flex; align-items: center; justify-content: space-between; gap: 10px;';
      banner.innerHTML = `
        <div style="display: flex; align-items: center; gap: 10px; min-width: 0;">
          <span style="color: #ef4444; font-size: 18px; flex-shrink: 0;">⚠️</span>
          <div style="font-size: 12px; color: var(--text-secondary); line-height: 1.4; min-width: 0;">
            <strong style="color: #ef4444; display: block;">${corruptedCount} ${corruptedCount === 1 ? 'Entry Requires Re-wrapping' : 'Entries Require Re-wrapping'}</strong>
            Mapped to previous key or corrupted.
          </div>
        </div>
        <div style="display: flex; gap: 6px; align-items: center; flex-shrink: 0;">
          <button type="button" class="btn btn-secondary trigger-recover-list-btn" style="height: 32px; font-size: 11px; font-weight: 600; padding: 0 10px; border-color: rgba(239, 68, 68, 0.4); color: #f87171;">
            Recover
          </button>
          <button type="button" class="btn btn-secondary trigger-purge-corrupted-list-btn" style="height: 32px; font-size: 11px; font-weight: 600; padding: 0 10px; border-color: rgba(239, 68, 68, 0.5); background: rgba(239, 68, 68, 0.12); color: #ef4444;">
            Delete
          </button>
        </div>
      `;
      banner.querySelector('.trigger-recover-list-btn').addEventListener('click', async () => {
        const { healAndVerifyAllEntries, getActiveVEK } = await import('../services/vault.js');
        const vek = getActiveVEK();
        const initialRes = await healAndVerifyAllEntries(vek);
        if (initialRes.healed > 0) {
          showToast(`Successfully recovered ${initialRes.healed} entries!`, 'success');
          refreshList();
          return;
        }

        const { showPasswordPromptModal } = await import('../components/modal.js');
        const prevPw = await showPasswordPromptModal({
          title: 'Recover Vault Entries',
          message: 'Enter your previous Master Password to decrypt and re-wrap entries into your active vault:',
          placeholder: 'Previous Master Password',
          confirmText: 'Recover Entries',
        });
        if (prevPw) {
          const res = await healAndVerifyAllEntries(vek, null, prevPw);
          if (res.healed > 0) {
            showToast(`Successfully recovered ${res.healed} entries!`, 'success');
            refreshList();
          } else {
            showToast('Could not decrypt entries with this password', 'error');
          }
        }
      });
      banner.querySelector('.trigger-purge-corrupted-list-btn').addEventListener('click', async () => {
        const { showConfirmModal } = await import('../components/modal.js');
        const confirm = await showConfirmModal({
          title: 'Permanently Delete Corrupted Entries?',
          message: `Are you sure you want to permanently delete the ${corruptedCount} unreadable corrupted entry/entries? They cannot be decrypted with your active master password and will be removed from this device and the cloud.`,
          confirmText: 'Permanently Delete',
          cancelText: 'Cancel',
          isDanger: true,
        });

        if (confirm) {
          const { purgeAllCorruptedEntries } = await import('../services/vault.js');
          const purged = await purgeAllCorruptedEntries();
          showToast(`Permanently deleted ${purged} corrupted entry/entries`, 'success');
          refreshList();
        }
      });
      listContainer.appendChild(banner);
    }

    // Render entries
    items.forEach((item, index) => {
      const card = createEntryCard(
        item,
        (id) => navigate('entry-detail', { id, mode: 'view' }),
        async (e, itm) => {
          await handleQuickCopy(itm);
        }
      );
      // Stagger animation
      card.style.animationDelay = `${Math.min(index * 30, 300)}ms`;
      listContainer.appendChild(card);
    });
  }

  refreshList();

  const handleVaultUpdated = () => {
    if (screen.isConnected) {
      refreshList();
    } else {
      window.removeEventListener('vaultguard:vault-updated', handleVaultUpdated);
    }
  };
  window.addEventListener('vaultguard:vault-updated', handleVaultUpdated);
}

async function handleQuickCopy(item) {
  try {
    const rawRecord = await getEntryById(item.id);
    if (!rawRecord) return;

    const vek = getActiveVEK();
    const decrypted = await decryptEntry(rawRecord.ciphertext, rawRecord.iv, vek, item.id, item.type);

    let textToCopy = '';
    let label = 'Credential';

    if (item.type === 'login') {
      textToCopy = decrypted.password || decrypted.username || '';
      label = 'Password';
    } else if (item.type === 'card') {
      textToCopy = decrypted.cardNumber || '';
      label = 'Card Number';
    } else if (item.type === 'note') {
      textToCopy = decrypted.content || '';
      label = 'Note';
    }

    if (textToCopy) {
      const res = await copySensitiveText(textToCopy);
      if (res && res.clearSeconds > 0) {
        showToast(`${label} copied (auto-clears in ${res.clearSeconds}s)`, 'success');
      } else {
        showToast(`${label} copied to clipboard`, 'success');
      }
    }
  } catch (err) {
    showToast('Failed to copy', 'error');
  }
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}
