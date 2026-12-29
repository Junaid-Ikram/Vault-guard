/**
 * VaultGuard — Sync Status Indicator Component (sync-indicator.js)
 * 
 * Displays real-time synchronization state with micro-animations:
 * - Green glowing dot when SYNCED
 * - Blue spinning indicator when SYNCING / CONNECTING
 * - Amber dot when OFFLINE
 * - Red warning dot when ERROR
 * 
 * Tap triggers instant `syncNow()` or opens Cloud Settings.
 */

import { getIcon } from './icons.js';
import {
  GLOBAL_SYNC_STATUS,
  getGlobalSyncStatus,
  subscribeGlobalSyncStatus,
  getEnrolledDeviceCount,
  syncNow,
} from '../services/sync-engine.js';
import { isCloudSignedIn } from '../services/cloud-auth.js';
import { getVaultMeta } from '../db/database.js';
import { showToast } from './toast.js';

/**
 * Creates an interactive Sync Status badge/pill element.
 * 
 * @param {object} [options={}]
 * @param {boolean} [options.showLabel=true]
 * @param {() => void} [options.onNavigateCloud]
 * @returns {HTMLElement}
 */
export function createSyncIndicator(options = {}) {
  const { showLabel = true, onNavigateCloud = null } = options;

  const pill = document.createElement('button');
  pill.type = 'button';
  pill.className = 'sync-indicator-pill';
  pill.id = 'sync-status-indicator';
  pill.setAttribute('aria-label', 'Cloud synchronization status');

  // Inject inline styles for the indicator pill
  pill.style.display = 'inline-flex';
  pill.style.alignItems = 'center';
  pill.style.gap = 'var(--space-2, 6px)';
  pill.style.padding = '4px 10px';
  pill.style.borderRadius = 'var(--radius-full, 9999px)';
  pill.style.fontSize = 'var(--font-size-xs, 12px)';
  pill.style.fontWeight = '500';
  pill.style.fontFamily = 'var(--font-family-body, inherit)';
  pill.style.border = '1px solid rgba(255, 255, 255, 0.1)';
  pill.style.background = 'rgba(255, 255, 255, 0.04)';
  pill.style.color = 'var(--text-secondary, #94a3b8)';
  pill.style.cursor = 'pointer';
  pill.style.transition = 'all 0.2s cubic-bezier(0.4, 0, 0.2, 1)';
  pill.style.userSelect = 'none';

  function renderState(status) {
    let dotColor = '#94a3b8';
    let label = 'Local Vault';
    let iconName = 'shield';
    let isSpinning = false;

    const signedIn = isCloudSignedIn() && cachedIsLinked;
    const isOnline = typeof navigator !== 'undefined' ? navigator.onLine !== false : true;

    if (!signedIn) {
      dotColor = '#94a3b8'; // Neutral Slate
      label = 'Local (Offline)';
      iconName = 'shield';
      isSpinning = false;
    } else if (!isOnline || status === GLOBAL_SYNC_STATUS.OFFLINE) {
      dotColor = '#f59e0b'; // Amber
      label = 'Offline';
      iconName = 'cloud';
      isSpinning = false;
    } else {
      switch (status) {
        case GLOBAL_SYNC_STATUS.SYNCED: {
          const deviceCount = getEnrolledDeviceCount();
          dotColor = '#10b981'; // Emerald
          label = deviceCount > 1 ? `Synced (${deviceCount} Devices)` : 'Cloud Backed Up';
          iconName = 'check';
          break;
        }
        case GLOBAL_SYNC_STATUS.SYNCING:
          dotColor = '#6366f1'; // Indigo
          label = 'Syncing...';
          iconName = 'refreshCw';
          isSpinning = true;
          break;
        case GLOBAL_SYNC_STATUS.CONNECTING:
          dotColor = '#818cf8';
          label = 'Connecting...';
          iconName = 'refreshCw';
          isSpinning = true;
          break;
        case GLOBAL_SYNC_STATUS.ERROR:
          dotColor = '#ef4444'; // Red
          label = 'Sync Error';
          iconName = 'alertTriangle';
          break;
        default:
          dotColor = '#f59e0b'; // Amber
          label = 'Offline';
          iconName = 'cloud';
          break;
      }
    }

    pill.innerHTML = `
      <span class="sync-dot" style="
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background-color: ${dotColor};
        box-shadow: 0 0 8px ${dotColor}80;
        display: inline-block;
        flex-shrink: 0;
      "></span>
      <span style="display: flex; align-items: center; ${isSpinning ? 'animation: spin 1.2s linear infinite;' : ''}">
        ${getIcon(iconName, { size: 13, color: dotColor })}
      </span>
      ${showLabel ? `<span class="sync-label" style="line-height: 1;">${label}</span>` : ''}
    `;
  }

  let cachedIsLinked = false;
  getVaultMeta().then((m) => {
    cachedIsLinked = Boolean(m?.cloudLinked);
    renderState(getGlobalSyncStatus());
  }).catch(() => {});

  // Initial render
  renderState(getGlobalSyncStatus());

  // Subscribe to live updates
  const unsubscribe = subscribeGlobalSyncStatus((newStatus) => {
    getVaultMeta().then((m) => {
      cachedIsLinked = Boolean(m?.cloudLinked);
      renderState(newStatus);
    }).catch(() => renderState(newStatus));
  });

  // Handle tap
  pill.addEventListener('click', async (e) => {
    e.stopPropagation();

    // 1. Signed out check: do NOT run sync or show success toast
    const meta = await getVaultMeta().catch(() => null);
    if (!meta?.cloudLinked || !isCloudSignedIn()) {
      showToast('Local vault only — Sign in to cloud to sync across devices', 'info');
      if (onNavigateCloud) {
        onNavigateCloud();
      }
      return;
    }

    // 2. Offline check: do NOT hang or pretend to sync
    if (typeof navigator !== 'undefined' && !navigator.onLine) {
      showToast('Offline — Changes are saved locally on this device', 'warning');
      renderState(GLOBAL_SYNC_STATUS.OFFLINE);
      return;
    }

    const currentStatus = getGlobalSyncStatus();
    if (currentStatus === GLOBAL_SYNC_STATUS.SYNCING) {
      showToast('Sync currently in progress...', 'info');
      return;
    }

    showToast('Syncing vault with cloud...', 'info');
    renderState(GLOBAL_SYNC_STATUS.SYNCING);

    try {
      const result = await syncNow({ forceAll: true });
      if (result.lastError && result.lastError.includes('Offline')) {
        showToast('Offline — Changes saved locally', 'info');
      } else if (result.failed > 0) {
        const detail = result.lastError ? ` (${result.lastError})` : '';
        showToast(`Sync completed with ${result.failed} retries${detail}`, 'warning');
      } else {
        showToast('Vault synchronized successfully', 'success');
      }
    } catch (err) {
      showToast(err.message || 'Sync failed', 'error');
    }

    if (onNavigateCloud && currentStatus === GLOBAL_SYNC_STATUS.OFFLINE) {
      onNavigateCloud();
    }
  });

  pill._cleanup = unsubscribe;
  return pill;
}
