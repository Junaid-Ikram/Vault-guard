/**
 * VaultGuard — Device Pairing Approval Modal (device-approval-modal.js)
 * 
 * Interactive security modal that prompts the user on an enrolled device
 * when another device requests pairing:
 * - Device name and identity key fingerprint
 * - Real-time countdown timer (10-minute TTL)
 * - Explicit security warning against unauthorized requests
 * - Approve & Transfer Key vs Deny actions
 */

import { getIcon } from './icons.js';
import { approvePairingRequest, denyPairingRequest } from '../services/device-trust.js';
import { showToast } from './toast.js';

/**
 * Prompts the user to approve or deny an incoming device pairing request.
 * 
 * @param {object} requestData 
 * @param {string} requestData.vaultId 
 * @param {string} requestData.requestId 
 * @param {string} requestData.deviceName 
 * @param {string} requestData.deviceId 
 * @param {string} requestData.expiresAt 
 * @returns {Promise<boolean>} True if approved, false if denied
 */
export function showDeviceApprovalModal(requestData) {
  return new Promise((resolve) => {
    // Backdrop overlay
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
    overlay.style.animation = 'fadeIn 0.2s ease-out';

    // Modal Card
    const modal = document.createElement('div');
    modal.className = 'card modal-card';
    modal.style.width = '100%';
    modal.style.maxWidth = '420px';
    modal.style.background = 'var(--surface-primary, #121124)';
    modal.style.border = '1px solid rgba(255, 255, 255, 0.12)';
    modal.style.borderRadius = 'var(--radius-xl, 20px)';
    modal.style.boxShadow = '0 20px 40px rgba(0, 0, 0, 0.5)';
    modal.style.padding = 'var(--space-6, 24px)';
    modal.style.display = 'flex';
    modal.style.flexDirection = 'column';
    modal.style.gap = 'var(--space-4, 16px)';
    modal.style.animation = 'scaleUp 0.25s cubic-bezier(0.16, 1, 0.3, 1)';

    const deviceName = requestData.deviceName || 'Android Device';
    const shortDeviceId = requestData.deviceId ? `${requestData.deviceId.slice(0, 8)}...${requestData.deviceId.slice(-6)}` : 'Unknown';

    modal.innerHTML = `
      <div style="display: flex; align-items: center; gap: var(--space-3); margin-bottom: 4px;">
        <div style="
          width: 44px;
          height: 44px;
          border-radius: 12px;
          background: rgba(99, 102, 241, 0.15);
          display: flex;
          align-items: center;
          justify-content: center;
          color: var(--accent-primary, #818cf8);
        ">
          ${getIcon('smartphone', { size: 24 })}
        </div>
        <div>
          <h3 style="margin: 0; font-size: var(--font-size-lg, 18px); font-weight: 700; color: var(--text-primary, #ffffff);">
            Pairing Request
          </h3>
          <span style="font-size: var(--font-size-xs, 12px); color: var(--text-secondary, #94a3b8);">
            Incoming device enrollment
          </span>
        </div>
      </div>

      <div style="
        background: rgba(255, 255, 255, 0.03);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: var(--radius-lg, 14px);
        padding: var(--space-4, 14px);
        display: flex;
        flex-direction: column;
        gap: var(--space-2, 8px);
      ">
        <div style="display: flex; justify-content: space-between; align-items: center;">
          <span style="font-size: var(--font-size-xs, 12px); color: var(--text-secondary, #94a3b8);">Device Name</span>
          <span style="font-weight: 600; font-size: var(--font-size-sm, 14px); color: var(--text-primary, #ffffff);">${deviceName}</span>
        </div>
        <div style="display: flex; justify-content: space-between; align-items: center;">
          <span style="font-size: var(--font-size-xs, 12px); color: var(--text-secondary, #94a3b8);">Device Fingerprint</span>
          <code style="font-size: var(--font-size-xs, 11px); color: var(--accent-primary, #818cf8); background: rgba(99, 102, 241, 0.1); padding: 2px 6px; border-radius: 4px;">${shortDeviceId}</code>
        </div>
        <div style="display: flex; justify-content: space-between; align-items: center;">
          <span style="font-size: var(--font-size-xs, 12px); color: var(--text-secondary, #94a3b8);">Time Remaining</span>
          <span id="pairing-timer" style="font-weight: 600; font-size: var(--font-size-xs, 12px); color: #f59e0b;">10:00</span>
        </div>
      </div>

      <div style="
        background: rgba(245, 158, 11, 0.08);
        border-left: 3px solid #f59e0b;
        padding: 10px 12px;
        border-radius: 0 8px 8px 0;
        font-size: var(--font-size-xs, 12px);
        line-height: 1.4;
        color: var(--text-secondary, #cbd5e1);
      ">
        <strong style="color: #f59e0b;">Security Notice:</strong> Only approve this request if you initiated it on your new device right now. Approving securely transfers your encrypted vault keys.
      </div>

      <div style="display: flex; gap: var(--space-3, 10px); margin-top: var(--space-2, 8px);">
        <button type="button" class="btn btn-secondary deny-pairing-btn" style="flex: 1; justify-content: center; height: 44px;">
          Deny
        </button>
        <button type="button" class="btn btn-primary approve-pairing-btn" style="flex: 1.5; justify-content: center; height: 44px;">
          Approve & Pair
        </button>
      </div>
    `;

    overlay.appendChild(modal);
    document.body.appendChild(overlay);

    // Live TTL countdown timer
    const timerEl = modal.querySelector('#pairing-timer');
    const expiresTimestamp = new Date(requestData.expiresAt).getTime();

    const intervalId = setInterval(() => {
      const remainingMs = expiresTimestamp - Date.now();
      if (remainingMs <= 0) {
        clearInterval(intervalId);
        timerEl.textContent = 'Expired';
        closeModal(false);
        showToast('Pairing request expired', 'warning');
      } else {
        const mins = Math.floor(remainingMs / 60000);
        const secs = Math.floor((remainingMs % 60000) / 1000);
        timerEl.textContent = `${mins}:${secs < 10 ? '0' : ''}${secs}`;
      }
    }, 1000);

    function closeModal(result) {
      clearInterval(intervalId);
      overlay.style.animation = 'fadeOut 0.2s ease-in forwards';
      setTimeout(() => {
        if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      }, 200);
      resolve(result);
    }

    // Approve handler
    const approveBtn = modal.querySelector('.approve-pairing-btn');
    approveBtn.addEventListener('click', async () => {
      approveBtn.disabled = true;
      approveBtn.textContent = 'Transferring...';

      try {
        await approvePairingRequest({
          vaultId: requestData.vaultId,
          requestId: requestData.requestId,
        });
        showToast(`Device "${deviceName}" paired successfully!`, 'success');
        closeModal(true);
      } catch (err) {
        showToast(err.message || 'Failed to approve pairing', 'error');
        approveBtn.disabled = false;
        approveBtn.textContent = 'Approve & Pair';
      }
    });

    // Deny handler
    const denyBtn = modal.querySelector('.deny-pairing-btn');
    denyBtn.addEventListener('click', async () => {
      try {
        await denyPairingRequest(requestData.vaultId, requestData.requestId);
        showToast('Pairing request denied', 'info');
      } catch (err) {}
      closeModal(false);
    });
  });
}
