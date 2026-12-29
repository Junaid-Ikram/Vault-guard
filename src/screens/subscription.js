/**
 * VaultGuard — Subscription & Plan Screen (subscription.js)
 *
 * Dedicated screen for managing VaultGuard Pro subscriptions,
 * viewing device allowances, subscription details (trial, renewal, expiry),
 * and managing/cancelling the subscription via Google Play.
 *
 * "Restore Purchases" has been removed per requirements.
 */

import { getIcon } from '../components/icons.js';
import {
  getSubscriptionStatus,
  refreshSubscriptionStatus,
  isPremiumActive,
  PLANS,
  MAX_DEVICES,
  onSubscriptionChange,
  checkDeviceEnrollmentLimit,
  getManageSubscriptionUrl,
  fetchOfferings,
  isTestStoreKey
} from '../services/subscription.js';
import { showPaywallModal } from '../components/paywall-modal.js';
import { showToast } from '../components/toast.js';
import { getVaultMeta } from '../db/database.js';

/**
 * Render the Subscription management screen
 * @param {HTMLElement} containerEl
 * @param {Function} navigate
 */
export async function renderSubscription(containerEl, navigate) {
  containerEl.innerHTML = '';

  const screen = document.createElement('div');
  screen.className = 'screen subscription-screen';

  // 1. Header
  const header = document.createElement('header');
  header.className = 'app-header';
  header.innerHTML = `
    <div style="display: flex; align-items: center; gap: var(--space-3, 10px);">
      <button type="button" class="btn-icon back-btn" id="subscription-back" aria-label="Back">
        ${getIcon('arrowLeft', { size: 20 })}
      </button>
      <div class="header-title">
        <span style="color: #c084fc; display: flex;">${getIcon('sparkles', { size: 20 })}</span>
        <span>Subscription & Plans</span>
      </div>
    </div>
  `;
  screen.appendChild(header);

  header.querySelector('#subscription-back').addEventListener('click', () => {
    navigate('settings');
  });

  // 2. Content Container
  const content = document.createElement('div');
  content.className = 'screen-container';
  content.style.gap = 'var(--space-4, 16px)';
  content.style.paddingBottom = 'var(--space-12, 48px)';
  screen.appendChild(content);

  containerEl.appendChild(screen);

  // Fetch live state
  await refreshSubscriptionStatus().catch(() => {});
  const vaultMeta = await getVaultMeta();
  const vaultId = vaultMeta?.vaultId;
  const status = getSubscriptionStatus();
  const limitCheck = await checkDeviceEnrollmentLimit(vaultId);

  const isPro = status.plan === PLANS.PRO;
  const currentDevices = limitCheck.currentCount || 1;
  const maxDevices = status.maxDevices || 1;
  const usagePercent = Math.min(100, Math.round((currentDevices / maxDevices) * 100));

  // Current Plan Hero Card
  const heroCard = document.createElement('div');
  heroCard.className = 'card';
  heroCard.style.padding = 'var(--space-5, 20px)';
  heroCard.style.display = 'flex';
  heroCard.style.flexDirection = 'column';
  heroCard.style.gap = 'var(--space-4, 16px)';
  heroCard.style.background = isPro
    ? 'linear-gradient(135deg, rgba(99, 102, 241, 0.12) 0%, rgba(168, 85, 247, 0.12) 100%)'
    : 'var(--bg-elevated)';
  heroCard.style.border = isPro
    ? '1px solid rgba(168, 85, 247, 0.35)'
    : '1px solid var(--border-subtle)';

  function getRenewalText(s) {
    if (s.isLifetime) {
      return 'Lifetime License (Never expires)';
    }
    if (!s.planExpiresAt) {
      return 'VaultGuard Pro Active';
    }
    const dateStr = new Date(s.planExpiresAt).toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric'
    });
    const periodLabel = s.periodType === 'MONTHLY' ? 'Monthly' : 'Annual';
    if (s.isCancelled || s.willRenew === false) {
      return `Expires on ${dateStr} (Auto-renewal cancelled)`;
    }
    return `Renews on ${dateStr} (${periodLabel} Plan)`;
  }

  function getTrialText(s) {
    if (!s.isTrial) return '';
    if (s.trialEndDate) {
      const trialDate = new Date(s.trialEndDate).toLocaleDateString(undefined, {
        year: 'numeric',
        month: 'short',
        day: 'numeric'
      });
      return `Free trial ends on ${trialDate}`;
    }
    if (s.planExpiresAt) {
      const expiryDate = new Date(s.planExpiresAt).toLocaleDateString(undefined, {
        year: 'numeric',
        month: 'short',
        day: 'numeric'
      });
      return `Free trial ends on ${expiryDate}`;
    }
    return 'Currently in free trial';
  }

  function getBadgeLabel(s) {
    if (!isPro) return '1 Device';
    if (s.isTrial) return 'Trial';
    if (s.isLifetime) return 'Lifetime';
    if (s.periodType === 'MONTHLY') return 'Monthly Pro';
    if (s.periodType === 'ANNUAL') return 'Annual Pro';
    return 'Active';
  }

  const trialText = getTrialText(status);

  heroCard.innerHTML = `
    <div style="display: flex; justify-content: space-between; align-items: center;">
      <div>
        <span style="font-size: var(--font-size-xs, 12px); color: var(--text-secondary); text-transform: uppercase; font-weight: 700; letter-spacing: 0.05em;">
          Current Membership
        </span>
        <h2 style="margin: 4px 0 0 0; font-size: 22px; font-weight: 800; color: var(--text-primary);">
          ${isPro ? 'VaultGuard Pro' : 'Free Tier'}
        </h2>
      </div>

      <div style="
        padding: 4px 12px;
        border-radius: 9999px;
        font-size: var(--font-size-xs, 11px);
        font-weight: 700;
        background: ${isPro ? (status.isTrial ? 'rgba(16, 185, 129, 0.2)' : 'rgba(168, 85, 247, 0.2)') : 'var(--bg-hover, rgba(0, 0, 0, 0.06))'};
        color: ${isPro ? (status.isTrial ? '#10b981' : 'var(--accent-primary)') : 'var(--text-secondary)'};
        border: 1px solid ${isPro ? (status.isTrial ? 'rgba(16, 185, 129, 0.4)' : 'rgba(168, 85, 247, 0.4)') : 'var(--border-subtle)'};
        text-transform: uppercase;
      ">
        ${getBadgeLabel(status)}
      </div>
    </div>

    <!-- Device Usage Meter -->
    <div style="display: flex; flex-direction: column; gap: 6px;">
      <div style="display: flex; justify-content: space-between; font-size: 12px; color: var(--text-secondary);">
        <span>Enrolled Devices</span>
        <span style="font-weight: 600; color: var(--text-primary);">${currentDevices} of ${maxDevices} used</span>
      </div>

      <!-- Progress Bar Track -->
      <div style="
        width: 100%;
        height: 8px;
        background: var(--bg-hover, rgba(0, 0, 0, 0.08));
        border-radius: 9999px;
        overflow: hidden;
      ">
        <div style="
          width: ${usagePercent}%;
          height: 100%;
          background: ${isPro ? 'linear-gradient(90deg, #6366f1, #a855f7)' : (currentDevices >= maxDevices ? '#f59e0b' : '#3b82f6')};
          border-radius: 9999px;
          transition: width 0.3s ease;
        "></div>
      </div>
    </div>

    <!-- Plan details section -->
    ${isPro ? `
      <!-- Renewal / Expiration info -->
      <div style="font-size: 12px; color: var(--text-secondary); display: flex; align-items: center; gap: 6px;">
        ${getIcon('calendar', { size: 14 }) || '•'}
        <span>${getRenewalText(status)}</span>
      </div>

      ${trialText ? `
        <!-- Trial conversion notice -->
        <div style="
          display: flex;
          align-items: center;
          gap: 10px;
          padding: 10px 12px;
          background: rgba(16, 185, 129, 0.1);
          border: 1px solid rgba(16, 185, 129, 0.25);
          border-radius: var(--radius-md, 10px);
          font-size: 12px;
          color: var(--text-primary);
        ">
          <span style="color: #10b981; display: flex; flex-shrink: 0;">
            ${getIcon('checkCircle2', { size: 16, color: '#10b981' })}
          </span>
          <div style="line-height: 1.4;">
            <strong style="color: #10b981;">${trialText}</strong>
            <div style="font-size: 11px; color: var(--text-secondary); margin-top: 2px;">
              You will be charged after your trial ends. Cancel anytime via Google Play.
            </div>
          </div>
        </div>
      ` : ''}

      ${status.isCancelled ? `
        <!-- Cancellation notice -->
        <div style="
          display: flex;
          align-items: center;
          gap: 10px;
          padding: 10px 12px;
          background: rgba(245, 158, 11, 0.1);
          border: 1px solid rgba(245, 158, 11, 0.25);
          border-radius: var(--radius-md, 10px);
          font-size: 12px;
          color: var(--text-primary);
        ">
          <span style="color: #f59e0b; display: flex; flex-shrink: 0;">⚠️</span>
          <div style="line-height: 1.4;">
            <strong style="color: #f59e0b;">Auto-renewal is cancelled</strong>
            <div style="font-size: 11px; color: var(--text-secondary); margin-top: 2px;">
              Your Pro access will continue until the current period expires. You can re-subscribe at any time.
            </div>
          </div>
        </div>
      ` : ''}
    ` : `
      <div style="font-size: 13px; color: var(--text-secondary); line-height: 1.5;">
        Connect up to 10 phones, tablets, or laptops with real-time end-to-end encrypted cloud sync. Includes a 30-Day Free Trial.
      </div>
      <button type="button" class="btn btn-primary upgrade-screen-btn" style="
        height: 44px;
        background: var(--accent-gradient, linear-gradient(135deg, #6366f1, #8b5cf6));
        border: none;
        font-weight: 700;
        gap: 8px;
        justify-content: center;
        color: #ffffff;
        box-shadow: 0 4px 15px rgba(99, 102, 241, 0.3);
      ">
        ${getIcon('sparkles', { size: 16 })}
        <span>Upgrade to Pro</span>
      </button>
    `}
  `;
  content.appendChild(heroCard);

  const upgradeBtn = heroCard.querySelector('.upgrade-screen-btn');
  if (upgradeBtn) {
    upgradeBtn.addEventListener('click', () => {
      showPaywallModal({
        currentDeviceCount: currentDevices,
        maxDevices: maxDevices,
        onUpgraded: () => {
          renderSubscription(containerEl, navigate);
        }
      });
    });
  }

  // Manage Subscription Card (only for Pro users)
  if (isPro) {
    const manageCard = document.createElement('div');
    manageCard.className = 'card manage-sub-card';
    manageCard.style.padding = 'var(--space-4, 16px)';
    manageCard.style.display = 'flex';
    manageCard.style.flexDirection = 'column';
    manageCard.style.gap = 'var(--space-3, 12px)';
    manageCard.style.border = '1px solid var(--border-subtle)';
    manageCard.style.background = 'var(--bg-elevated)';

    manageCard.innerHTML = `
      <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 4px;">
        <span style="color: var(--text-secondary); display: flex;">${getIcon('settings', { size: 16 })}</span>
        <span style="font-size: 13px; font-weight: 700; color: var(--text-primary);">Manage Subscription</span>
      </div>

      <button type="button" class="btn btn-secondary manage-sub-btn" style="
        width: 100%;
        height: 44px;
        justify-content: space-between;
        font-size: 13px;
        font-weight: 600;
      ">
        <span>Manage on Google Play</span>
        <span style="font-size: 11px; color: var(--text-secondary);">Change plan or cancel</span>
      </button>

      <div style="font-size: 11px; color: var(--text-secondary); line-height: 1.5; text-align: center; padding: 0 4px;">
        Subscription billing is managed by Google Play. To change your plan, update payment methods, or cancel renewal, tap above to open Google Play subscription management.
      </div>
    `;
    content.appendChild(manageCard);

    // Open Google Play manage subscription
    manageCard.querySelector('.manage-sub-btn').addEventListener('click', async () => {
      const url = getManageSubscriptionUrl();
      try {
        // Use Capacitor's Plugins registry (available at runtime on native)
        if (window.Capacitor?.Plugins?.Browser) {
          await window.Capacitor.Plugins.Browser.open({ url });
        } else {
          window.open(url, '_blank');
        }
      } catch (e) {
        window.open(url, '_blank');
      }
    });

  }

  // Feature Comparison Section
  const comparisonSection = document.createElement('div');
  comparisonSection.innerHTML = `
    <div class="section-header" style="margin-bottom: var(--space-2, 8px);">
      <span class="section-title">Feature Comparison by Plan</span>
    </div>

    <div class="card" style="padding: 0; overflow-x: auto; border: 1px solid var(--border-subtle); background: var(--bg-elevated);">
      <table style="width: 100%; border-collapse: collapse; font-size: 11.5px; text-align: left; min-width: 360px;">
        <thead>
          <tr style="background: var(--bg-hover, rgba(0, 0, 0, 0.03)); border-bottom: 1px solid var(--border-subtle);">
            <th style="padding: 10px 12px; font-weight: 600; color: var(--text-secondary);">Feature</th>
            <th style="padding: 10px 10px; font-weight: 600; text-align: center; color: var(--text-secondary);">Free</th>
            <th style="padding: 10px 10px; font-weight: 700; text-align: center; color: #6366f1;">Monthly</th>
            <th style="padding: 10px 10px; font-weight: 800; text-align: center; color: #2563eb; background: rgba(37, 99, 235, 0.06);">Annual</th>
          </tr>
        </thead>
        <tbody>
          <tr style="border-bottom: 1px solid var(--border-subtle);">
            <td style="padding: 10px 12px; color: var(--text-primary); font-weight: 500;">Allowed Devices</td>
            <td style="padding: 10px 10px; text-align: center; color: var(--text-secondary);">1 Device</td>
            <td style="padding: 10px 10px; text-align: center; font-weight: 600; color: var(--text-primary);">Up to 10</td>
            <td style="padding: 10px 10px; text-align: center; font-weight: 700; color: #2563eb; background: rgba(37, 99, 235, 0.04);">Up to 10</td>
          </tr>
          <tr style="border-bottom: 1px solid var(--border-subtle);">
            <td style="padding: 10px 12px; color: var(--text-primary); font-weight: 500;">AES-256-GCM Keystore Vault</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700;">✓</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700;">✓</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700; background: rgba(37, 99, 235, 0.04);">✓</td>
          </tr>
          <tr style="border-bottom: 1px solid var(--border-subtle);">
            <td style="padding: 10px 12px; color: var(--text-primary); font-weight: 500;">Android AutoFill Integration</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700;">✓</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700;">✓</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700; background: rgba(37, 99, 235, 0.04);">✓</td>
          </tr>
          <tr style="border-bottom: 1px solid var(--border-subtle);">
            <td style="padding: 10px 12px; color: var(--text-primary); font-weight: 500;">Offline-First Local Access</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700;">✓</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700;">✓</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700; background: rgba(37, 99, 235, 0.04);">✓</td>
          </tr>
          <tr style="border-bottom: 1px solid var(--border-subtle);">
            <td style="padding: 10px 12px; color: var(--text-primary); font-weight: 500;">Real-Time Multi-Device Sync</td>
            <td style="padding: 10px 10px; text-align: center; color: var(--text-tertiary);">—</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700;">✓</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700; background: rgba(37, 99, 235, 0.04);">✓</td>
          </tr>
          <tr style="border-bottom: 1px solid var(--border-subtle);">
            <td style="padding: 10px 12px; color: var(--text-primary); font-weight: 500;">Multiple Custom Categories</td>
            <td style="padding: 10px 10px; text-align: center; color: var(--text-tertiary);">—</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700;">✓</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700; background: rgba(37, 99, 235, 0.04);">✓</td>
          </tr>
          <tr style="border-bottom: 1px solid var(--border-subtle);">
            <td style="padding: 10px 12px; color: var(--text-primary); font-weight: 500;">Repair & Re-wrap Vault Entries</td>
            <td style="padding: 10px 10px; text-align: center; color: var(--text-tertiary);">—</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700;">✓</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700; background: rgba(37, 99, 235, 0.04);">✓</td>
          </tr>
          <tr style="border-bottom: 1px solid var(--border-subtle);">
            <td style="padding: 10px 12px; color: var(--text-primary); font-weight: 500;">Regenerate 24-Word Recovery Key</td>
            <td style="padding: 10px 10px; text-align: center; color: var(--text-tertiary);">—</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700;">✓</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700; background: rgba(37, 99, 235, 0.04);">✓</td>
          </tr>
          <tr style="border-bottom: 1px solid var(--border-subtle);">
            <td style="padding: 10px 12px; color: var(--text-primary); font-weight: 500;">Export & Import AEAD Backups</td>
            <td style="padding: 10px 10px; text-align: center; color: var(--text-tertiary);">—</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700;">✓</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700; background: rgba(37, 99, 235, 0.04);">✓</td>
          </tr>
          <tr style="border-bottom: 1px solid var(--border-subtle);">
            <td style="padding: 10px 12px; color: var(--text-primary); font-weight: 500;">Instant Device Revocation</td>
            <td style="padding: 10px 10px; text-align: center; color: var(--text-tertiary);">—</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700;">✓</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700; background: rgba(37, 99, 235, 0.04);">✓</td>
          </tr>
          <tr style="border-bottom: 1px solid var(--border-subtle); background: rgba(37, 99, 235, 0.03);">
            <td style="padding: 10px 12px; color: #1e3a8a; font-weight: 700;">
              🛡️ Master Password Uninstall Protection
              <div style="font-size: 10px; color: var(--text-tertiary); font-weight: 400;">Device Administrator Mode</div>
            </td>
            <td style="padding: 10px 10px; text-align: center; color: var(--text-tertiary);">—</td>
            <td style="padding: 10px 10px; text-align: center; color: var(--text-tertiary); font-size: 11px;">—</td>
            <td style="padding: 10px 10px; text-align: center; color: #2563eb; font-weight: 800; background: rgba(37, 99, 235, 0.08);">
              ✓ Exclusive
            </td>
          </tr>
          <tr>
            <td style="padding: 10px 12px; color: var(--text-primary); font-weight: 500;">30-Day Risk-Free Trial</td>
            <td style="padding: 10px 10px; text-align: center; color: var(--text-tertiary);">—</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700;">✓ Included</td>
            <td style="padding: 10px 10px; text-align: center; color: #10b981; font-weight: 700; background: rgba(37, 99, 235, 0.04);">✓ Included</td>
          </tr>
        </tbody>
      </table>
    </div>
  `;
  content.appendChild(comparisonSection);

  // Zero Knowledge Guarantee Footer
  const footerNote = document.createElement('div');
  footerNote.style.fontSize = 'var(--font-size-xs, 11px)';
  footerNote.style.color = 'var(--text-secondary, #64748b)';
  footerNote.style.textAlign = 'center';
  footerNote.style.lineHeight = '1.5';
  footerNote.style.padding = '0 var(--space-4)';
  footerNote.innerHTML = `
    🔒 <strong>Zero-Knowledge Promise:</strong> Subscriptions grant access to the encrypted cloud relay fabric.
    VaultGuard and RevenueCat never receive, store, or have access to your master password or encryption keys.
  `;
  content.appendChild(footerNote);
}
