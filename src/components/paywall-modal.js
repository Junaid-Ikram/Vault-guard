/**
 * VaultGuard — Subscription Paywall Modal (paywall-modal.js)
 *
 * Renders an upgrade modal when a user hits device limits
 * or triggers an upgrade to VaultGuard Pro.
 *
 * Prices are fetched dynamically from RevenueCat offerings (Google Play store prices)
 * so the UI always reflects the real store-configured pricing in the user's local currency.
 * Hardcoded fallback prices are ONLY shown while offerings are loading or on web/dev.
 */import { getIcon } from './icons.js';
import { purchaseSubscription, isPremiumActive, fetchOfferings, isTestStoreKey, PRODUCT_IDS, FEATURES } from '../services/subscription.js';
import { showToast } from './toast.js';

// Fallback prices matching official store subscription tiers
// Updated dynamically once Google Play offerings resolve
const FALLBACK_PRICES = {
  ANNUAL: { priceString: 'Rs. 2,000', label: 'Pro Annual', perPeriod: '/year' },
  MONTHLY: { priceString: 'Rs. 250', label: 'Pro Monthly', perPeriod: '/month' }
};

/**
 * Map RevenueCat package data to a simplified pricing entry.
 * @param {Array} packages - From fetchOfferings()
 * @returns {Object} planKey -> { priceString, label, perPeriod, introPrice }
 */
function mapOfferingsToPricing(packages) {
  const pricing = {};

  for (const pkg of packages) {
    const id = pkg.productId?.toLowerCase() || '';
    const type = (pkg.packageType || pkg.identifier || '').toUpperCase();

    let planKey = null;
    if (id.includes('annual') && !id.includes('monthly')) {
      planKey = 'ANNUAL';
    } else if (id.includes('annual') && id.includes('monthly')) {
      planKey = 'ANNUAL_MONTHLY';
    } else if (id.includes('month') && !id.includes('annual')) {
      planKey = 'MONTHLY';
    } else if (id.includes('lifetime')) {
      planKey = 'LIFETIME';
    } else if (type === 'ANNUAL' || type === '$RC_ANNUAL') {
      planKey = 'ANNUAL';
    } else if (type === 'MONTHLY' || type === '$RC_MONTHLY') {
      planKey = 'MONTHLY';
    }

    if (planKey) {
      pricing[planKey] = {
        priceString: pkg.priceString || '',
        price: pkg.price ?? 0,
        currencyCode: pkg.currencyCode || '',
        label: pkg.title || planKey,
        introPrice: pkg.introPrice,
        perPeriod: planKey === 'ANNUAL' ? '/yr' : '/mo',
        _raw: pkg
      };
    }
  }

  return pricing;
}

/**
 * Show the interactive Pro Upgrade Paywall modal
 * @param {object} [options]
 * @param {Function} [options.onUpgraded]
 * @param {Function} [options.onDismiss]
 * @param {number} [options.currentDeviceCount]
 * @param {number} [options.maxDevices]
 * @param {string} [options.feature]
 * @param {string} [options.requiredPlan]
 * @param {string} [options.reason]
 */
export function showPaywallModal(options = {}) {
  const {
    onUpgraded,
    onUpgradeComplete,
    onDismiss,
    currentDeviceCount = 1,
    maxDevices = 1,
    userId = null,
    feature = null,
    requiredPlan = null,
    reason = null
  } = options;
  const upgradeCallback = onUpgraded || onUpgradeComplete;

  // Check if modal is already showing
  if (document.getElementById('vaultguard-paywall-modal-overlay')) {
    return;
  }

  const isAnnualFeature = feature === FEATURES.UNINSTALL_PROTECTION || requiredPlan === 'ANNUAL';

  const overlay = document.createElement('div');
  overlay.id = 'vaultguard-paywall-modal-overlay';
  overlay.className = 'modal-backdrop';
  overlay.style.position = 'fixed';
  overlay.style.inset = '0';
  overlay.style.backgroundColor = 'rgba(0, 0, 0, 0.82)';
  overlay.style.backdropFilter = 'blur(10px)';
  overlay.style.display = 'flex';
  overlay.style.alignItems = 'center';
  overlay.style.justifyContent = 'center';
  overlay.style.padding = 'var(--space-4, 16px)';
  overlay.style.zIndex = '999999';

  let selectedPlan = isAnnualFeature ? 'ANNUAL' : 'ANNUAL';
  let dynamicPricing = null;

  // Derive dynamic header text based on feature
  let badgeText = isAnnualFeature ? '🛡️ Pro Annual Exclusive' : 'VaultGuard Pro';
  let titleText = 'Unlock Multi-Device Sync';
  let subtitleText = `Free plan is limited to ${maxDevices} device. Upgrade to Pro to connect up to 10 phones, tablets, and computers with real-time end-to-end encryption.`;

  if (isAnnualFeature) {
    titleText = 'Unlock Uninstall Protection';
    subtitleText = reason || 'Master Password Uninstall Protection (Android Device Administrator) is exclusive to VaultGuard Pro Annual. Prevents anyone from uninstalling or tampering with VaultGuard without your Master Password.';
  } else if (feature === FEATURES.CUSTOM_CATEGORIES) {
    titleText = 'Unlock Custom Categories';
    subtitleText = reason || 'Free plan includes default categories. Upgrade to VaultGuard Pro to create unlimited custom categories with personalized icons and color codes.';
  } else if (feature === FEATURES.REWRAP_ENTRIES) {
    titleText = 'Unlock Vault Entry Repair';
    subtitleText = reason || 'Repairing, re-wrapping, and verifying older vault entries with your active encryption keys is a VaultGuard Pro feature.';
  } else if (feature === FEATURES.REGENERATE_RECOVERY_KEY) {
    titleText = 'Unlock Recovery Key Regeneration';
    subtitleText = reason || 'Regenerating your 24-word emergency recovery key and rotating backup credentials is a VaultGuard Pro feature.';
  } else if (feature === FEATURES.ENCRYPTED_BACKUPS) {
    titleText = 'Unlock Encrypted Backups';
    subtitleText = reason || 'Exporting and restoring full encrypted AEAD JSON vault backups is a VaultGuard Pro feature.';
  } else if (reason) {
    subtitleText = reason;
  }

  const modal = document.createElement('div');
  modal.className = 'card paywall-modal-content';
  modal.style.width = '100%';
  modal.style.maxWidth = '440px';
  modal.style.maxHeight = '90vh';
  modal.style.overflowY = 'auto';
  modal.style.padding = 'var(--space-6, 24px)';
  modal.style.display = 'flex';
  modal.style.flexDirection = 'column';
  modal.style.gap = 'var(--space-4, 16px)';
  modal.style.border = isAnnualFeature ? '2px solid var(--accent-primary)' : '1px solid var(--border-default)';
  modal.style.boxShadow = 'var(--shadow-xl)';
  modal.style.background = 'var(--bg-elevated)';
  modal.style.borderRadius = 'var(--radius-xl, 16px)';
  modal.style.color = 'var(--text-primary)';

  modal.innerHTML = `
    <!-- Header Badge -->
    <div style="display: flex; justify-content: space-between; align-items: flex-start;">
      <div style="
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 4px 10px;
        background: ${isAnnualFeature ? 'rgba(37, 99, 235, 0.15)' : 'linear-gradient(135deg, rgba(99, 102, 241, 0.2), rgba(168, 85, 247, 0.2))'};
        border: 1px solid ${isAnnualFeature ? 'rgba(37, 99, 235, 0.4)' : 'rgba(168, 85, 247, 0.35)'};
        border-radius: 9999px;
        font-size: 11px;
        font-weight: 700;
        color: var(--accent-primary);
        text-transform: uppercase;
        letter-spacing: 0.05em;
      ">
        ${getIcon('sparkles', { size: 14 })} ${badgeText}
      </div>

      <button type="button" class="btn-icon paywall-close-btn" style="color: var(--text-secondary); margin-top: -6px; margin-right: -6px;" aria-label="Close">
        ${getIcon('x', { size: 20 })}
      </button>
    </div>

    <!-- Title & Subtitle -->
    <div style="text-align: left;">
      <h2 style="margin: 0 0 6px 0; font-size: 20px; font-weight: 800; color: var(--text-primary); letter-spacing: -0.02em;">
        ${titleText}
      </h2>
      <p style="margin: 0; font-size: 13px; line-height: 1.5; color: var(--text-secondary);">
        ${subtitleText}
      </p>
    </div>div>

    <!-- 30-Day Free Trial Notice -->
    <div style="
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 10px 12px;
      background: rgba(16, 185, 129, 0.12);
      border: 1px solid rgba(16, 185, 129, 0.3);
      border-radius: var(--radius-md, 10px);
      font-size: 12px;
      color: var(--text-primary);
    ">
      <span style="color: #10b981; display: flex; flex-shrink: 0;">
        ${getIcon('checkCircle2', { size: 18, color: '#10b981' })}
      </span>
      <div style="line-height: 1.4;">
        <strong style="color: #10b981;">30-Day Free Trial on all plans</strong>
        <div class="trial-charge-note" style="font-size: 11px; color: var(--text-secondary);">
          Full Pro access for 30 days — cancel anytime before trial ends.
        </div>
      </div>
    </div>

    <!-- Feature Highlights -->
    <div style="
      display: flex;
      flex-direction: column;
      gap: 8px;
      padding: 12px;
      background: var(--bg-hover, rgba(0, 0, 0, 0.03));
      border-radius: var(--radius-md, 12px);
      border: 1px solid var(--border-subtle);
      font-size: 12px;
      color: var(--text-primary);
    ">
      <div style="display: flex; align-items: center; gap: 8px;">
        <span style="color: #10b981; display: flex;">${getIcon('checkCircle2', { size: 15, color: '#10b981' })}</span>
        <span><strong>Up to 10 Devices</strong> — phones, tablets & laptops synced together</span>
      </div>
      <div style="display: flex; align-items: center; gap: 8px;">
        <span style="color: #10b981; display: flex;">${getIcon('checkCircle2', { size: 15, color: '#10b981' })}</span>
        <span><strong>Instant Cloud Sync</strong> — real-time updates in milliseconds</span>
      </div>
      <div style="display: flex; align-items: center; gap: 8px;">
        <span style="color: #10b981; display: flex;">${getIcon('checkCircle2', { size: 15, color: '#10b981' })}</span>
        <span><strong>Zero-Knowledge E2EE</strong> — AES-256-GCM Keystore (we never see keys)</span>
      </div>
      <div style="display: flex; align-items: center; gap: 8px;">
        <span style="color: #10b981; display: flex;">${getIcon('checkCircle2', { size: 15, color: '#10b981' })}</span>
        <span><strong>Smart Conflict Protection</strong> — automatic 3-tier LWW resolution</span>
      </div>
      <div style="display: flex; align-items: center; gap: 8px;">
        <span style="color: #10b981; display: flex;">${getIcon('checkCircle2', { size: 15, color: '#10b981' })}</span>
        <span><strong>Priority Recovery</strong> — 24-word emergency key & cloud restore</span>
      </div>
    </div>

    <!-- Pricing Plans Selector (prices populated dynamically) -->
    <div class="plans-selector" style="display: flex; flex-direction: column; gap: 8px;">
    </div>

    <!-- CTA Buttons -->
    <div style="display: flex; flex-direction: column; gap: 8px; margin-top: 4px;">
      <button type="button" class="btn btn-primary upgrade-cta-btn" style="
        width: 100%;
        height: 48px;
        font-size: 14px;
        font-weight: 700;
        background: var(--accent-gradient, linear-gradient(135deg, #6366f1 0%, #8b5cf6 100%));
        border: none;
        border-radius: 10px;
        color: #ffffff;
        display: flex;
        align-items: center;
        justify-content: center;
        gap: 8px;
        box-shadow: 0 4px 15px rgba(99, 102, 241, 0.3);
        cursor: pointer;
      ">
        ${getIcon('sparkles', { size: 16 })}
        <span class="cta-label">Start 30-Day Free Trial</span>
      </button>

      <div style="display: flex; justify-content: center; align-items: center; padding: 2px 4px;">
        <span style="font-size: 10px; color: var(--text-tertiary);">
          Subscription managed via Google Play. Cancel anytime.
        </span>
      </div>
    </div>
  `;

  overlay.appendChild(modal);
  document.body.appendChild(overlay);

  // Close handlers
  const closeModal = (isDismissal = false) => {
    if (overlay.parentNode) {
      overlay.parentNode.removeChild(overlay);
    }
    if (isDismissal && onDismiss) onDismiss();
  };

  modal.querySelector('.paywall-close-btn').addEventListener('click', () => closeModal(true));
  overlay.addEventListener('click', (e) => {
    if (e.target === overlay) closeModal(true);
  });

  // Helper to render pricing plans into the selector
  function renderPricingPlans(pricing) {
    const selector = modal.querySelector('.plans-selector');
    if (!selector) return;

    const annualPrice = pricing?.ANNUAL?.priceString || FALLBACK_PRICES.ANNUAL.priceString;
    const monthlyPrice = pricing?.MONTHLY?.priceString || FALLBACK_PRICES.MONTHLY.priceString;

    // Build plan options HTML matching the exact subscription tiers
    const plans = [
      {
        key: 'ANNUAL',
        label: 'Pro Annual',
        subtitle: 'Maximum security with anti-tamper protection',
        trialNote: '🎉 30-Day Free Trial Included',
        priceStr: annualPrice,
        pricePer: '/ year',
        badge: '★ BEST VALUE • SAVE 33%',
        badgeBg: 'var(--accent-primary)'
      },
      {
        key: 'MONTHLY',
        label: 'Pro Monthly',
        subtitle: 'Multi-device sync with total flexibility',
        trialNote: '🎉 30-Day Free Trial Included',
        priceStr: monthlyPrice,
        pricePer: '/ month',
        badge: null,
        badgeBg: null
      }
    ];

    // Auto-select first plan if current selection doesn't exist
    if (!plans.find(p => p.key === selectedPlan)) {
      selectedPlan = 'ANNUAL';
    }

    selector.innerHTML = plans.map(plan => {
      const isActive = plan.key === selectedPlan;
      return `
        <div class="plan-option${isActive ? ' active' : ''}" data-plan="${plan.key}" style="
          display: flex;
          align-items: center;
          justify-content: space-between;
          padding: 12px 14px;
          border-radius: 12px;
          border: ${isActive ? '2px solid var(--accent-primary)' : '1px solid var(--border-subtle)'};
          background: ${isActive ? 'rgba(99, 102, 241, 0.12)' : 'var(--bg-hover, rgba(0, 0, 0, 0.03))'};
          cursor: pointer;
          position: relative;
          transition: all 0.2s ease;
        ">
          ${plan.badge ? `
            <div style="position: absolute; top: -9px; right: 14px; background: ${plan.badgeBg}; color: #ffffff; font-size: 10px; font-weight: 800; padding: 2px 8px; border-radius: 9999px; text-transform: uppercase;">
              ${plan.badge}
            </div>
          ` : ''}
          <div>
            <div style="font-weight: 700; font-size: 14px; color: var(--text-primary);">${plan.label}</div>
            <div style="font-size: 11px; color: var(--text-secondary);">${plan.subtitle}</div>
            <div style="font-size: 10px; color: #10b981; font-weight: 600; margin-top: 2px;">${plan.trialNote}</div>
          </div>
          <div style="text-align: right;">
            <div style="font-weight: 800; font-size: 15px; color: var(--text-primary);">${plan.priceStr}</div>
            <div style="font-size: 10px; color: var(--text-secondary);">${plan.pricePer}</div>
          </div>
        </div>
      `;
    }).join('');

    // Re-attach click handlers for plan elements
    selector.querySelectorAll('.plan-option').forEach(opt => {
      opt.addEventListener('click', () => {
        updateSelection(opt.getAttribute('data-plan'));
      });
    });

    // Update CTA button text
    updateCtaText();

    // Enable CTA button
    const ctaBtn = modal.querySelector('.upgrade-cta-btn');
    if (ctaBtn) {
      ctaBtn.disabled = false;
      ctaBtn.style.opacity = '1';
    }
  }

  function updateCtaText() {
    const ctaLabel = modal.querySelector('.cta-label');
    if (!ctaLabel) return;

    const plan = dynamicPricing?.[selectedPlan] || FALLBACK_PRICES[selectedPlan];
    if (plan && plan.priceString) {
      ctaLabel.textContent = `Start 30-Day Free Trial — Then ${plan.priceString} ${plan.perPeriod || ''}`.trim();
    } else {
      ctaLabel.textContent = 'Start 30-Day Free Trial';
    }
  }

  // Plan selection handler
  const updateSelection = (planKey) => {
    selectedPlan = planKey;
    const planOptions = modal.querySelectorAll('.plan-option');
    planOptions.forEach((opt) => {
      const match = opt.getAttribute('data-plan') === planKey;
      if (match) {
        opt.classList?.add?.('active');
        opt.style.borderColor = 'var(--accent-primary)';
        opt.style.background = 'rgba(99, 102, 241, 0.12)';
        opt.style.borderWidth = '2px';
      } else {
        opt.classList?.remove?.('active');
        opt.style.borderColor = 'var(--border-subtle)';
        opt.style.background = 'var(--bg-hover, rgba(0, 0, 0, 0.03))';
        opt.style.borderWidth = '1px';
      }
    });

    updateCtaText();
  };

  // Initial render immediately using fallback pricing
  renderPricingPlans(FALLBACK_PRICES);

  // Upgrade CTA click
  const ctaBtn = modal.querySelector('.upgrade-cta-btn');
  ctaBtn.addEventListener('click', async () => {
    if (ctaBtn.disabled) return;
    ctaBtn.disabled = true;
    ctaBtn.innerHTML = `<span>Processing...</span>`;

    const res = await purchaseSubscription(selectedPlan, userId);
    if (res.success) {
      showToast('Welcome to VaultGuard Pro! Multi-device sync is now unlocked.', 'success');
      closeModal(false);
      if (upgradeCallback) upgradeCallback();
    } else {
      ctaBtn.disabled = false;
      ctaBtn.style.opacity = '1';
      ctaBtn.innerHTML = `${getIcon('sparkles', { size: 16 })} <span class="cta-label">Start 30-Day Free Trial</span>`;
      updateCtaText();
      if (!res.userCancelled) {
        showToast(res.error || 'Upgrade was not completed.', 'error');
      }
    }
  });

  // Fetch dynamic pricing asynchronously from RevenueCat
  fetchOfferings().then(result => {
    if (!overlay.parentNode) return;

    if (result?.packages && result.packages.length > 0) {
      dynamicPricing = mapOfferingsToPricing(result.packages);
      renderPricingPlans(dynamicPricing);
    }
  }).catch(() => {
    // Keep fallback prices
  });
}
