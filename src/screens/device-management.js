/**
 * VaultGuard — Trusted Device Management Screen (device-management.js)
 * 
 * Manages:
 * 1. Viewing all enrolled and trusted devices.
 * 2. Revoking devices with cryptographic VEK rotation and re-encryption.
 * 3. Pairing new devices via ECDH HKDF authenticated protocol.
 * 4. Hardware-backed device identity key verification.
 */

import { getIcon } from '../components/icons.js';
import {
  getEnrolledDevices,
  requestDevicePairing,
  waitForPairingApproval,
  revokeDeviceAndRotateVEK,
  ensureCloudVaultAndDeviceProvisioned,
} from '../services/device-trust.js';
import { getDeviceId, getDeviceIdentityInfo } from '../crypto/device-identity.js';
import { getVaultMeta } from '../db/database.js';
import { showToast } from '../components/toast.js';
import { showConfirmModal, showPasswordPromptModal, showRecoveryKeyModal } from '../components/modal.js';
import { checkDeviceEnrollmentLimit, canAccessFeature, FEATURES } from '../services/subscription.js';
import { showPaywallModal } from '../components/paywall-modal.js';
import { getFirebaseAuth, getFirebaseDb } from '../services/firebase-config.js';
import { doc, getDoc } from 'firebase/firestore';

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = String(str ?? '');
  return div.innerHTML;
}

/**
 * Renders the Device Management Screen.
 * 
 * @param {HTMLElement} containerEl 
 * @param {(screenId: string, params?: object) => void} navigate 
 */
export async function renderDeviceManagement(containerEl, navigate) {
  containerEl.innerHTML = '';

  const screen = document.createElement('div');
  screen.className = 'screen';

  // 1. Header
  const header = document.createElement('header');
  header.className = 'app-header';
  header.innerHTML = `
    <div style="display: flex; align-items: center; gap: var(--space-3, 10px);">
      <button type="button" class="btn-icon back-btn" id="device-mgmt-back" aria-label="Back">
        ${getIcon('arrowLeft', { size: 20 })}
      </button>
      <div class="header-title">
        <span style="color: var(--accent-primary); display: flex;">${getIcon('smartphone', { size: 22 })}</span>
        <span>Trusted Devices</span>
      </div>
    </div>
    <button type="button" class="btn btn-primary pair-device-header-btn" style="display: none;" aria-hidden="true">
      ${getIcon('plus', { size: 14 })}
      <span>Pair Device</span>
    </button>
  `;
  screen.appendChild(header);

  header.querySelector('#device-mgmt-back').addEventListener('click', () => {
    navigate('cloud-settings');
  });

  // 2. Content Container
  const content = document.createElement('div');
  content.className = 'screen-container';
  content.style.gap = 'var(--space-4, 16px)';
  content.style.paddingBottom = 'var(--space-12, 48px)';
  screen.appendChild(content);

  containerEl.appendChild(screen);

  const currentDeviceId = await getDeviceId();
  const identityInfo = await getDeviceIdentityInfo();
  const vaultMeta = await getVaultMeta();
  const auth = getFirebaseAuth();
  const user = auth?.currentUser;
  const vaultId = user?.uid || vaultMeta?.vaultId;

  // Header "Pair Device" action with subscription device limit enforcement
  const pairHeaderBtn = header.querySelector('.pair-device-header-btn');
  if (pairHeaderBtn) {
    pairHeaderBtn.addEventListener('click', async () => {
      const limitCheck = await checkDeviceEnrollmentLimit(vaultId);
      if (!limitCheck.allowed) {
        showPaywallModal({
          currentDeviceCount: limitCheck.currentCount,
          maxDevices: limitCheck.maxAllowed,
          onUpgraded: () => {
            renderDeviceManagement(containerEl, navigate);
          }
        });
      } else {
        showPairingInstructionsModal(vaultId);
      }
    });
  }

  // Render "This Device" Card
  const thisDeviceCard = document.createElement('div');
  thisDeviceCard.className = 'card';
  thisDeviceCard.style.padding = 'var(--space-4, 16px)';
  thisDeviceCard.style.display = 'flex';
  thisDeviceCard.style.flexDirection = 'column';
  thisDeviceCard.style.gap = 'var(--space-3, 10px)';

  thisDeviceCard.innerHTML = `
    <div style="display: flex; justify-content: space-between; align-items: center;">
      <span style="font-size: var(--font-size-xs, 12px); font-weight: 700; color: var(--accent-primary, #818cf8); text-transform: uppercase; letter-spacing: 0.05em;">
        This Device
      </span>
      <span style="
        background: rgba(16, 185, 129, 0.15);
        color: #10b981;
        font-size: var(--font-size-xs, 11px);
        font-weight: 600;
        padding: 3px 8px;
        border-radius: 9999px;
      ">Current Device (Active)</span>
    </div>

    <div style="display: flex; align-items: center; gap: var(--space-3, 10px);">
      <div style="
        width: 42px;
        height: 42px;
        border-radius: 12px;
        background: rgba(99, 102, 241, 0.12);
        display: flex;
        align-items: center;
        justify-content: center;
        color: var(--accent-primary, #818cf8);
      ">
        ${getIcon('smartphone', { size: 22 })}
      </div>
      <div style="flex: 1; min-width: 0;">
        <strong style="font-size: var(--font-size-sm, 14px); color: var(--text-primary, #ffffff); display: block;">
          ${identityInfo?.platform === 'android' ? 'Android Device (Keystore)' : 'Web Client'}
        </strong>
        <span style="font-size: var(--font-size-xs, 12px); color: var(--text-secondary, #94a3b8); font-family: monospace;">
          ${currentDeviceId ? `${currentDeviceId.slice(0, 10)}...${currentDeviceId.slice(-8)}` : 'Unknown'}
        </span>
      </div>
      <button type="button" class="btn-icon copy-device-id-btn" title="Copy device ID">
        ${getIcon('copy', { size: 16 })}
      </button>
    </div>

    <div style="
      background: rgba(255, 255, 255, 0.02);
      border: 1px solid rgba(255, 255, 255, 0.06);
      border-radius: var(--radius-md, 8px);
      padding: 8px 12px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: var(--font-size-xs, 12px);
      color: var(--text-secondary, #94a3b8);
    ">
      <span>Hardware Identity Key</span>
      <span style="color: #10b981; font-weight: 600; display: flex; align-items: center; gap: 4px;">
        ${getIcon('shieldCheck', { size: 14, color: '#10b981' })} ECDSA P-256
      </span>
    </div>
  `;
  content.appendChild(thisDeviceCard);

  thisDeviceCard.querySelector('.copy-device-id-btn').addEventListener('click', () => {
    if (navigator.clipboard && currentDeviceId) {
      navigator.clipboard.writeText(currentDeviceId);
      showToast('Device ID copied to clipboard', 'info');
    }
  });

  // Render "Enrolled Devices" Section
  const enrolledSection = document.createElement('div');
  enrolledSection.innerHTML = `
    <div class="section-header" style="display: flex; justify-content: space-between; align-items: center; margin-bottom: var(--space-2, 8px);">
      <span class="section-title">All Enrolled Devices</span>
      <button type="button" class="btn-icon refresh-devices-btn" title="Refresh devices">
        ${getIcon('refreshCw', { size: 16 })}
      </button>
    </div>
    <div class="devices-list" style="display: flex; flex-direction: column; gap: var(--space-3, 10px);">
      <div class="card" style="padding: var(--space-4); text-align: center; color: var(--text-secondary);">
        Loading enrolled devices...
      </div>
    </div>
  `;
  content.appendChild(enrolledSection);

  const devicesListEl = enrolledSection.querySelector('.devices-list');

  async function loadDevices() {
    const currentAuth = getFirebaseAuth();
    const currentUser = currentAuth?.currentUser;
    const currentMeta = await getVaultMeta().catch(() => null);
    const activeVaultId = currentUser?.uid || currentMeta?.vaultId || vaultId;

    if (!activeVaultId || !currentUser) {
      devicesListEl.innerHTML = `
        <div class="card" style="padding: var(--space-4); text-align: center; color: var(--text-secondary);">
          Connect a cloud account to view and manage trusted devices.
        </div>
      `;
      return;
    }

    try {
      const db = getFirebaseDb();
      if (db && currentUser && currentDeviceId) {
        const compId = `${currentUser.uid}_${currentDeviceId}`;
        const currentDevSnap = await getDoc(doc(db, 'vaults', activeVaultId, 'devices', compId)).catch(() => null);
        if (currentDevSnap && currentDevSnap.exists() && currentDevSnap.data()?.isRevoked === true) {
          const { handleRevokedDeviceLockdown } = await import('../services/cloud-auth.js');
          await handleRevokedDeviceLockdown(currentDevSnap.data());
          showToast('This device was revoked by the vault owner. Access denied.', 'error');
          navigate('cloud-settings');
          return;
        }
      }

      await ensureCloudVaultAndDeviceProvisioned().catch((err) => {
        if (err.code === 'DEVICE_REVOKED') {
          showToast('This device was revoked. Access denied.', 'error');
          navigate('cloud-settings');
          return;
        }
      });
      const devices = await getEnrolledDevices(activeVaultId);
      devicesListEl.innerHTML = '';

      if (devices.length === 0) {
        devicesListEl.innerHTML = `
          <div class="card" style="padding: var(--space-3, 12px) var(--space-4, 14px); display: flex; align-items: center; justify-content: space-between;">
            <div style="display: flex; align-items: center; gap: var(--space-3, 10px);">
              <div style="
                width: 36px;
                height: 36px;
                border-radius: 10px;
                background: rgba(99, 102, 241, 0.1);
                display: flex;
                align-items: center;
                justify-content: center;
                color: var(--accent-primary, #818cf8);
                flex-shrink: 0;
              ">
                ${getIcon('smartphone', { size: 18 })}
              </div>
              <div style="min-width: 0;">
                <div style="display: flex; align-items: center; gap: 6px;">
                  <strong style="font-size: var(--font-size-sm, 13px); color: var(--text-primary, #ffffff);">
                    ${identityInfo?.platform === 'android' ? 'Android Device' : 'Primary Device'}
                  </strong>
                  <span style="font-size: 10px; background: rgba(16, 185, 129, 0.15); color: #10b981; padding: 1px 6px; border-radius: 4px; font-weight: 600;">YOU</span>
                </div>
                <span style="font-size: var(--font-size-xs, 11px); color: var(--text-tertiary, #64748b);">
                  Enrolled • Active
                </span>
              </div>
            </div>
            <span style="font-size: var(--font-size-xs, 11px); color: #10b981; font-weight: 600; padding: 3px 8px; border-radius: 9999px; background: rgba(16, 185, 129, 0.15);">Active</span>
          </div>
        `;
        return;
      }

      devices.forEach((dev) => {
        const isCurrent = dev.deviceId === currentDeviceId;
        const isRevoked = Boolean(dev.isRevoked);
        const isPrimary = dev.enrolledByDeviceId === 'primary' || dev.isPrimary === true;
        const enrolledDate = dev.enrolledAt ? new Date(dev.enrolledAt).toLocaleDateString() : 'Unknown';

        const devCard = document.createElement('div');
        devCard.className = 'card';
        devCard.style.padding = 'var(--space-3, 12px) var(--space-4, 14px)';
        devCard.style.display = 'flex';
        devCard.style.alignItems = 'center';
        devCard.style.justifyContent = 'space-between';
        devCard.style.opacity = isRevoked ? '0.6' : '1';

        devCard.innerHTML = `
          <div style="display: flex; align-items: center; gap: var(--space-3, 10px); min-width: 0;">
            <div style="
              width: 36px;
              height: 36px;
              border-radius: 10px;
              background: ${isRevoked ? 'rgba(239, 68, 68, 0.1)' : 'rgba(99, 102, 241, 0.1)'};
              display: flex;
              align-items: center;
              justify-content: center;
              color: ${isRevoked ? '#ef4444' : 'var(--accent-primary, #818cf8)'};
              flex-shrink: 0;
            ">
              ${getIcon(isRevoked ? 'slash' : 'smartphone', { size: 18 })}
            </div>
            <div style="min-width: 0;">
              <div style="display: flex; align-items: center; gap: 6px;">
                <strong style="font-size: var(--font-size-sm, 13px); color: var(--text-primary, #ffffff); ${isRevoked ? 'text-decoration: line-through;' : ''}">
                  ${escapeHtml(dev.deviceName || 'Android Device')}
                </strong>
                ${isCurrent ? '<span style="font-size: 10px; background: rgba(16, 185, 129, 0.15); color: #10b981; padding: 1px 6px; border-radius: 4px; font-weight: 600;">YOU</span>' : ''}
              </div>
              <span style="font-size: var(--font-size-xs, 11px); color: var(--text-tertiary, #64748b);">
                Enrolled: ${enrolledDate} ${isRevoked ? '• Revoked' : ''}
              </span>
            </div>
          </div>

          <div>
            ${!isCurrent && !isRevoked && !isPrimary ? `
              <button type="button" class="btn btn-secondary revoke-device-btn" style="
                padding: 4px 10px;
                height: 30px;
                font-size: var(--font-size-xs, 11px);
                color: #ef4444;
                border-color: rgba(239, 68, 68, 0.3);
              ">Revoke</button>
            ` : ''}
            ${isPrimary ? `
              <span style="font-size: var(--font-size-xs, 11px); color: var(--accent-primary, #818cf8); font-weight: 600; padding: 2px 8px; border-radius: 9999px; background: rgba(99, 102, 241, 0.1);">Primary</span>
            ` : ''}
            ${isRevoked ? `
              <span style="font-size: var(--font-size-xs, 11px); color: #ef4444; font-weight: 600;">Revoked</span>
            ` : ''}
          </div>
        `;

        const revokeBtn = devCard.querySelector('.revoke-device-btn');
        if (revokeBtn) {
          revokeBtn.addEventListener('click', async () => {
            if (!canAccessFeature(FEATURES.DEVICE_REVOCATION)) {
              showPaywallModal({
                feature: FEATURES.DEVICE_REVOCATION,
                reason: 'Instant hardware device revocation and VEK rotation is a VaultGuard Pro feature.'
              });
              return;
            }

            const confirmed = await showConfirmModal({
              title: `Revoke "${dev.deviceName || 'Device'}"?`,
              message: 'Revoking this device will immediately prevent it from making cloud requests, rotate your vault encryption keys so the old key cannot decrypt your cloud vault, and lock the vault on that device the next time it connects.\n\nIf you recover this device later, it must be re-enrolled as a new trusted device.',
              confirmText: 'Revoke & Rotate Key',
              cancelText: 'Cancel',
              isDanger: true,
            });

            if (confirmed) {
              const password = await showPasswordPromptModal({
                title: 'Authorize VEK Rotation',
                message: 'Enter your Master Password to authorize key rotation and entry re-encryption:',
                confirmText: 'Authorize Revocation',
                cancelText: 'Cancel',
                inputType: 'password',
              });

              if (password) {
                showToast('Rotating vault encryption key and re-encrypting entries...', 'info');
                try {
                  const res = await revokeDeviceAndRotateVEK({
                    vaultId,
                    targetDeviceId: dev.deviceId,
                    masterPassword: password,
                  });

                  showToast(`Device revoked! VEK rotated to v${res.newVekVersion} (${res.reEncryptedCount} entries updated).`, 'success');
                  if (res.newRecoveryKey) {
                    await showRecoveryKeyModal(res.newRecoveryKey);
                  }
                  await loadDevices();
                } catch (err) {
                  showToast(err.message || 'Failed to revoke device', 'error');
                }
              }
            }
          });
        }

        devicesListEl.appendChild(devCard);
      });
    } catch (e) {
      console.error('[DeviceManagement] Could not load remote devices:', e);
      devicesListEl.innerHTML = `
        <div class="card" style="padding: var(--space-4, 16px); display: flex; flex-direction: column; gap: var(--space-3, 10px);">
          <div style="display: flex; align-items: center; gap: var(--space-3, 10px); color: #f59e0b;">
            ${getIcon('alertTriangle', { size: 20 })}
            <span style="font-size: var(--font-size-sm, 13px); font-weight: 600;">Unable to fetch cloud devices</span>
          </div>
          <p style="font-size: var(--font-size-xs, 12px); color: var(--text-secondary); margin: 0;">
            ${escapeHtml(e.message || 'Network error connecting to device directory.')}
          </p>
          <button type="button" class="btn btn-secondary retry-load-devices-btn" style="align-self: flex-start; padding: 4px 12px; height: 32px; font-size: 12px;">
            Retry Connection
          </button>
        </div>
      `;
      const retryBtn = devicesListEl.querySelector('.retry-load-devices-btn');
      if (retryBtn) {
        retryBtn.addEventListener('click', () => loadDevices());
      }
    }
  }

  enrolledSection.querySelector('.refresh-devices-btn').addEventListener('click', () => {
    loadDevices();
  });

  // Initial load
  await loadDevices();
}

/**
 * Displays device pairing instructions and options modal.
 * @param {string} vaultId 
 */
function showPairingInstructionsModal(vaultId) {
  const overlay = document.createElement('div');
  overlay.className = 'modal-backdrop';
  overlay.style.position = 'fixed';
  overlay.style.inset = '0';
  overlay.style.backgroundColor = 'rgba(0, 0, 0, 0.75)';
  overlay.style.backdropFilter = 'blur(8px)';
  overlay.style.display = 'flex';
  overlay.style.alignItems = 'center';
  overlay.style.justifyContent = 'center';
  overlay.style.padding = 'var(--space-4, 16px)';
  overlay.style.zIndex = '99999';

  const modal = document.createElement('div');
  modal.className = 'card';
  modal.style.width = '100%';
  modal.style.maxWidth = '420px';
  modal.style.padding = 'var(--space-6, 24px)';
  modal.style.display = 'flex';
  modal.style.flexDirection = 'column';
  modal.style.gap = 'var(--space-4, 16px)';

  modal.innerHTML = `
    <div style="display: flex; align-items: center; gap: var(--space-3);">
      <div style="
        width: 40px;
        height: 40px;
        border-radius: 12px;
        background: rgba(99, 102, 241, 0.15);
        display: flex;
        align-items: center;
        justify-content: center;
        color: var(--accent-primary, #818cf8);
      ">
        ${getIcon('smartphone', { size: 22 })}
      </div>
      <div>
        <h3 style="margin: 0; font-size: var(--font-size-base, 16px); font-weight: 700; color: var(--text-primary, #ffffff);">
          Pair Another Device
        </h3>
        <span style="font-size: var(--font-size-xs, 12px); color: var(--text-secondary, #94a3b8);">
          End-to-End Encrypted Key Transfer
        </span>
      </div>
    </div>

    <div style="
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid rgba(255, 255, 255, 0.08);
      border-radius: var(--radius-lg, 12px);
      padding: var(--space-4, 14px);
      display: flex;
      flex-direction: column;
      gap: var(--space-3, 10px);
      font-size: var(--font-size-xs, 12px);
      line-height: 1.5;
      color: var(--text-secondary, #cbd5e1);
    ">
      <div>
        <strong style="color: #ffffff; display: block;">Step 1: On your new device</strong>
        Open VaultGuard, sign into your cloud account, and tap <em>"Request Pairing"</em>.
      </div>
      <div>
        <strong style="color: #ffffff; display: block;">Step 2: On this device</strong>
        A secure approval popup will appear automatically with the new device's name and fingerprint.
      </div>
      <div>
        <strong style="color: #ffffff; display: block;">Step 3: Direct Key Exchange</strong>
        Both devices perform an ephemeral ECDH key exchange with transcript binding. Your vault key is transferred securely.
      </div>
    </div>

    <button type="button" class="btn btn-primary close-instructions-btn" style="width: 100%; height: 42px; justify-content: center;">
      Got It, Listening for Requests
    </button>
  `;

  overlay.appendChild(modal);
  document.body.appendChild(overlay);

  modal.querySelector('.close-instructions-btn').addEventListener('click', () => {
    if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
  });
}
