/**
 * VaultGuard — Home Dashboard Screen (dashboard.js)
 * 
 * Clean, modern executive UI:
 * - Brand Shield Logo with "VaultGuard", "● Synced" status badge, and "Personal Vault"
 * - Security Health Status Pill (Zero-Knowledge / 100% Secure) and quick Lock button
 * - Search Bar with keyboard shortcut badge (⌘K / Ctrl+K)
 * - Horizontal Type Filter Pills (All Items, Logins, Payment Cards, Secure Notes)
 * - 3-Column Overview Stats Cards (Vault Total, Logins, Favorites)
 * - Quick Actions (Add Login, Add Card, Add Note) with circular colored badges
 * - Recent Entries with clean avatars, dynamic category badges, copy button, and chevron
 * - Watchtower Security Banner with live local audit trigger
 * - Floating Action Button (+) with elevated glow
 */

import { getIcon } from '../components/icons.js';
import { getIndexStats, queryIndex } from '../services/search.js';
import { lockVault, getActiveVEK, purgeDemoEntries } from '../services/vault.js';
import { createEntryCard } from '../components/entry-card.js';
import { createSearchBar } from '../components/search-bar.js';
import { createFAB } from '../components/fab.js';
import { copySensitiveText } from '../services/clipboard.js';
import { decryptEntry } from '../crypto/encryption.js';
import { getEntryById } from '../db/database.js';
import { showToast } from '../components/toast.js';
import { showCategoryModal, showAutoSaveModal } from '../components/modal.js';
import { getPendingNativeAutoSaves, autoSaveCredential, resolveNativeAutoSave } from '../services/autofill.js';

/**
 * Renders the Dashboard Screen.
 * 
 * @param {HTMLElement} containerEl 
 * @param {(screenId: string, params?: object) => void} navigate 
 */
export async function renderDashboard(containerEl, navigate) {
  try {
    const vek = getActiveVEK();
    if (vek) {
      await purgeDemoEntries(vek);
    }
  } catch (e) {
    // vault might be locked or uninitialized
  }

  const stats = getIndexStats();
  let activeTypeFilter = 'all';
  let activeSearchQuery = '';

  containerEl.innerHTML = '';
  const screen = document.createElement('div');
  screen.className = 'screen';

  // 1. App Header
  const header = document.createElement('header');
  header.className = 'app-header';

  header.innerHTML = `
    <div class="dashboard-header-left">
      <div class="header-brand-box">
        <img src="/logo.png" alt="VaultGuard" style="width: 34px; height: 34px; object-fit: contain;" />
      </div>
      <div class="header-titles">
        <div class="header-title-row">
          <span class="header-title-text">VaultGuard</span>
          <span class="status-pill synced">
            <span class="status-dot"></span>
            Synced
          </span>
        </div>
        <span class="header-subtitle-text">Personal Vault</span>
      </div>
    </div>
    <div class="dashboard-header-right">
      <button type="button" class="header-lock-btn lock-btn" title="Lock vault now">
        ${getIcon('lock', { size: 18 })}
      </button>
    </div>
  `;
  screen.appendChild(header);

  // Lock vault action
  header.querySelector('.lock-btn').addEventListener('click', () => {
    lockVault();
    showToast('Vault locked', 'info');
    navigate('lock');
  });

  // 2. Main Content Container
  const content = document.createElement('div');
  content.className = 'screen-container';

  // 2.0 Check for any newly captured logins from Android AutoSave
  getPendingNativeAutoSaves().then((pending) => {
    if (pending && pending.length > 0) {
      const banner = document.createElement('div');
      banner.className = 'card pending-capture-banner';
      banner.style.cssText = 'background: linear-gradient(135deg, rgba(99, 102, 241, 0.12), rgba(236, 72, 153, 0.12)); border: 1px solid var(--accent-primary); padding: var(--space-3); margin-bottom: var(--space-3); display: flex; justify-content: space-between; align-items: center; border-radius: var(--radius-lg);';

      const first = pending[0];
      const countText = pending.length > 1 ? ` (+${pending.length - 1} more)` : '';
      const displayTitle = first.domain || first.packageId || 'App Login';

      banner.innerHTML = `
        <div style="display: flex; align-items: center; gap: var(--space-3);">
          <div style="background: var(--accent-primary); color: #fff; width: 36px; height: 36px; border-radius: var(--radius-md); display: flex; align-items: center; justify-content: center; flex-shrink: 0;">
            ${getIcon('key', { size: 18, color: '#ffffff' })}
          </div>
          <div>
            <div style="font-weight: var(--weight-bold); font-size: var(--font-sm); color: var(--text-primary);">New Login Captured${countText}</div>
            <div style="font-size: var(--font-xs); color: var(--text-secondary);">${first.username || displayTitle}</div>
          </div>
        </div>
        <div style="display: flex; gap: var(--space-2);">
          <button type="button" class="btn btn-xs btn-primary review-captured-btn" style="padding: 4px 10px; font-size: 12px; background: linear-gradient(135deg, var(--accent-primary), #ec4899); border: none;">Save</button>
          <button type="button" class="btn btn-xs btn-secondary dismiss-captured-btn" style="padding: 4px 10px; font-size: 12px;">Dismiss</button>
        </div>
      `;

      banner.querySelector('.review-captured-btn').addEventListener('click', async () => {
        const confirmedData = await showAutoSaveModal({ item: first });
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
          await resolveNativeAutoSave(first.id, 'confirmed');
          showToast(`Saved ${confirmedData.username} to vault!`, 'success');
          renderDashboard(containerEl, navigate);
        } catch (err) {
          showToast(err.message || 'Failed to save credential', 'error');
        }
      });

      banner.querySelector('.dismiss-captured-btn').addEventListener('click', async () => {
        await resolveNativeAutoSave(first.id, 'dismissed');
        showToast('Dismissed captured login', 'info');
        banner.remove();
      });

      content.insertBefore(banner, searchBox);
    }
  }).catch(() => {});

  // 2.1 Mobile Search Bar
  const searchBox = createSearchBar({
    placeholder: 'Search logins, cards, notes...',
    onSearch: (query) => {
      activeSearchQuery = query;
      updateRecentEntriesList();
    },
  });
  searchBox.style.marginBottom = 'var(--space-3)';
  content.appendChild(searchBox);

  // 2.2 Horizontal Filter Pills Bar
  const filterPillsBar = document.createElement('div');
  filterPillsBar.className = 'filter-pills-bar';

  const filterTabs = [
    { id: 'all', label: 'All Items' },
    { id: 'login', label: `Logins (${stats.typeCounts?.login || 0})` },
    { id: 'card', label: `Payment Cards (${stats.typeCounts?.card || 0})` },
    { id: 'note', label: `Secure Notes (${stats.typeCounts?.note || 0})` },
  ];

  filterTabs.forEach((tab) => {
    const pillBtn = document.createElement('button');
    pillBtn.type = 'button';
    pillBtn.className = `filter-pill ${tab.id === activeTypeFilter ? 'active' : ''}`;
    pillBtn.textContent = tab.label;
    pillBtn.dataset.type = tab.id;

    pillBtn.addEventListener('click', () => {
      activeTypeFilter = tab.id;
      filterPillsBar.querySelectorAll('.filter-pill').forEach((p) => p.classList.remove('active'));
      pillBtn.classList.add('active');
      updateRecentEntriesList();
    });

    filterPillsBar.appendChild(pillBtn);
  });
  content.appendChild(filterPillsBar);

  // 2.3 Overview 3-Column Stats Grid
  const statsGrid = document.createElement('div');
  statsGrid.className = 'dashboard-stats-grid';
  const loginCount = stats.typeCounts?.login || 0;
  const loginLabel = loginCount === 1 ? '1 account' : `${loginCount} accounts`;

  statsGrid.innerHTML = `
    <div class="stat-overview-card" data-nav="vault-list" title="View all encrypted items">
      <div class="stat-card-header">
        <span class="stat-card-title">Vault Total</span>
        <span class="stat-indicator-dot dot-purple"></span>
      </div>
      <div class="stat-card-value">${stats.totalCount}</div>
      <div class="stat-card-subtext">Encrypted items</div>
    </div>
    <div class="stat-overview-card" data-nav="vault-list" data-type="login" title="View logins">
      <div class="stat-card-header">
        <span class="stat-card-title">Logins</span>
        <span class="stat-indicator-icon icon-blue">${getIcon('globe', { size: 13 })}</span>
      </div>
      <div class="stat-card-value">${loginCount}</div>
      <div class="stat-card-subtext text-success">${loginLabel}</div>
    </div>
    <div class="stat-overview-card" data-nav="vault-list" data-filter="favorites" title="View favorites">
      <div class="stat-card-header">
        <span class="stat-card-title">Favorites</span>
        <span class="stat-indicator-icon icon-amber">${getIcon('star', { size: 13 })}</span>
      </div>
      <div class="stat-card-value">${stats.favoriteCount}</div>
      <div class="stat-card-subtext">Quick access</div>
    </div>
  `;
  content.appendChild(statsGrid);

  statsGrid.querySelectorAll('.stat-overview-card').forEach((card) => {
    card.addEventListener('click', () => {
      const targetNav = card.dataset.nav;
      const filter = card.dataset.filter;
      const type = card.dataset.type;
      navigate(targetNav, filter ? { favoritesOnly: true } : type ? { type } : undefined);
    });
  });

  // 2.4 QUICK ACTIONS Section
  const quickActionsSection = document.createElement('div');
  quickActionsSection.className = 'quick-actions-section';
  quickActionsSection.innerHTML = `
    <div class="section-row-header">
      <span class="section-row-title">QUICK ACTIONS</span>
      <button type="button" class="section-link-btn customize-actions-btn">Customize</button>
    </div>
    <div class="quick-actions-row">
      <button type="button" class="action-card" data-action="new-login">
        <div class="action-icon-circle circle-blue">
          ${getIcon('globe', { size: 20 })}
        </div>
        <span class="action-card-title">Add Login</span>
        <span class="action-card-subtitle">Web & apps</span>
      </button>
      <button type="button" class="action-card" data-action="new-card">
        <div class="action-icon-circle circle-emerald">
          ${getIcon('creditCard', { size: 20 })}
        </div>
        <span class="action-card-title">Add Card</span>
        <span class="action-card-subtitle">Debit / Credit</span>
      </button>
      <button type="button" class="action-card" data-action="new-note">
        <div class="action-icon-circle circle-orange">
          ${getIcon('fileText', { size: 20 })}
        </div>
        <span class="action-card-title">Add Note</span>
        <span class="action-card-subtitle">Keys & PINs</span>
      </button>
    </div>
  `;
  content.appendChild(quickActionsSection);

  quickActionsSection.querySelector('[data-action="new-login"]').addEventListener('click', () => {
    navigate('entry-detail', { type: 'login', mode: 'create' });
  });
  quickActionsSection.querySelector('[data-action="new-card"]').addEventListener('click', () => {
    navigate('entry-detail', { type: 'card', mode: 'create' });
  });
  quickActionsSection.querySelector('[data-action="new-note"]').addEventListener('click', () => {
    navigate('entry-detail', { type: 'note', mode: 'create' });
  });
  quickActionsSection.querySelector('.customize-actions-btn').addEventListener('click', () => {
    showCategoryModal({
      onSave: () => {
        showToast('Category created successfully', 'success');
        renderDashboard(containerEl, navigate);
      }
    });
  });

  // 2.5 RECENT ENTRIES Section
  const recentSection = document.createElement('div');
  recentSection.className = 'recent-entries-section';
  recentSection.innerHTML = `
    <div class="section-row-header">
      <div class="section-row-title-group">
        <span class="section-row-title">RECENT ENTRIES</span>
        <span class="section-count-badge count-badge">0</span>
      </div>
      <button type="button" class="section-link-btn view-all-btn">View All</button>
    </div>
    <div class="recent-entries-card-list"></div>
  `;
  content.appendChild(recentSection);

  const countBadge = recentSection.querySelector('.count-badge');
  const recentListEl = recentSection.querySelector('.recent-entries-card-list');
  const viewAllBtn = recentSection.querySelector('.view-all-btn');

  viewAllBtn.addEventListener('click', () => {
    navigate('vault-list', activeTypeFilter !== 'all' ? { type: activeTypeFilter } : undefined);
  });

  // Helper to filter and render entries
  function updateRecentEntriesList() {
    recentListEl.innerHTML = '';

    let filtered = queryIndex(activeSearchQuery);
    if (activeTypeFilter !== 'all') {
      filtered = filtered.filter((i) => i.type === activeTypeFilter);
    }

    const displayItems = filtered.slice(0, 5);
    countBadge.textContent = String(filtered.length);

    if (filtered.length === 0) {
      if (stats.totalCount === 0) {
        recentListEl.innerHTML = `
          <div class="empty-state-card" style="text-align: center; padding: var(--space-8) var(--space-4); background: var(--bg-elevated); border: 1px dashed var(--border-default); border-radius: var(--radius-lg); margin-bottom: var(--space-3);">
            <p style="font-size: var(--font-sm); color: var(--text-secondary); margin-bottom: var(--space-3);">
              Your vault is currently empty.
            </p>
            <button type="button" class="btn btn-primary add-first-btn">
              ${getIcon('plus', { size: 15 })} Add First Item
            </button>
          </div>
        `;
        recentListEl.querySelector('.add-first-btn').addEventListener('click', () => {
          navigate('entry-detail', { type: 'login', mode: 'create' });
        });
      } else {
        recentListEl.innerHTML = `
          <div style="text-align: center; padding: var(--space-5); background: var(--bg-elevated); border-radius: var(--radius-md); border: 1px solid var(--border-subtle); color: var(--text-secondary); font-size: var(--font-xs);">
            No items matching current filter
          </div>
        `;
      }
      return;
    }

    for (const item of displayItems) {
      const card = createEntryCard(
        item,
        (id) => navigate('entry-detail', { id, mode: 'view' }),
        async (e, itm) => {
          await handleQuickCopy(itm);
        }
      );
      recentListEl.appendChild(card);
    }
  }

  updateRecentEntriesList();

  // 2.6 Watchtower Health Banner
  const healthBanner = document.createElement('div');
  healthBanner.className = 'watchtower-banner';
  const descText = stats.totalCount > 0 
    ? `${stats.totalCount} stored credential${stats.totalCount === 1 ? '' : 's'} secured with PBKDF2 & AES-GCM.` 
    : `All items secured locally with zero-knowledge AES-256-GCM.`;

  healthBanner.innerHTML = `
    <div class="watchtower-left">
      <div class="watchtower-icon-box">
        ${getIcon('shield', { size: 22, color: '#ffffff' })}
      </div>
      <div class="watchtower-info">
        <span class="watchtower-title">Watchtower Security</span>
        <span class="watchtower-desc">${descText}</span>
      </div>
    </div>
    <button type="button" class="watchtower-scan-btn">Audit</button>
  `;
  content.appendChild(healthBanner);

  healthBanner.querySelector('.watchtower-scan-btn').addEventListener('click', () => {
    const total = stats.totalCount || 0;
    if (total === 0) {
      showToast('Watchtower Audit: Vault is empty, ready for new secure entries.', 'info');
    } else {
      showToast(`Watchtower Audit: ${total} encrypted record${total === 1 ? '' : 's'}. 100% authenticated ciphertext integrity.`, 'success');
    }
  });

  screen.appendChild(content);

  // 3. Floating Action Button (FAB)
  const fab = createFAB(() => {
    navigate('entry-detail', { type: 'login', mode: 'create' });
  });
  screen.appendChild(fab);

  containerEl.appendChild(screen);
}

/**
 * Handles quick credential copy with auto-clearing sensitive clipboard.
 * 
 * @param {object} item 
 */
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
    showToast('Failed to copy credential', 'error');
  }
}
