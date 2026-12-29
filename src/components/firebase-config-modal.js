/**
 * VaultGuard — Firebase Cloud Configuration Modal (firebase-config-modal.js)
 * 
 * Allows users to configure, paste, and test their Firebase project credentials
 * directly within the application without needing manual code edits.
 */

import { getIcon } from './icons.js';
import {
  getSavedFirebaseConfig,
  saveFirebaseConfig,
  clearFirebaseConfig,
  isFirebaseConfigured,
} from '../services/firebase-config.js';
import { showToast } from './toast.js';

/**
 * Shows the Firebase Configuration Modal.
 * 
 * @param {object} [options]
 * @param {Function} [options.onSaved]
 * @param {Function} [options.onDismiss]
 */
export function showFirebaseConfigModal(options = {}) {
  const { onSaved, onDismiss } = options;

  // Prevent multiple modals
  if (document.getElementById('vaultguard-firebase-config-overlay')) {
    return;
  }

  const existingConfig = getSavedFirebaseConfig() || {};

  const overlay = document.createElement('div');
  overlay.id = 'vaultguard-firebase-config-overlay';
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

  const modal = document.createElement('div');
  modal.className = 'card firebase-config-modal-content';
  modal.style.width = '100%';
  modal.style.maxWidth = '460px';
  modal.style.maxHeight = '92vh';
  modal.style.overflowY = 'auto';
  modal.style.padding = 'var(--space-6, 24px)';
  modal.style.display = 'flex';
  modal.style.flexDirection = 'column';
  modal.style.gap = 'var(--space-4, 16px)';
  modal.style.border = '1px solid rgba(99, 102, 241, 0.35)';
  modal.style.boxShadow = '0 20px 45px -10px rgba(99, 102, 241, 0.25), 0 0 25px rgba(59, 130, 246, 0.15)';
  modal.style.background = 'linear-gradient(180deg, #18182b 0%, #0c0d19 100%)';
  modal.style.borderRadius = 'var(--radius-xl, 16px)';
  modal.style.color = '#ffffff';

  modal.innerHTML = `
    <!-- Modal Header -->
    <div style="display: flex; justify-content: space-between; align-items: flex-start;">
      <div style="display: flex; align-items: center; gap: var(--space-3, 10px);">
        <div style="
          width: 40px;
          height: 40px;
          border-radius: 10px;
          background: rgba(99, 102, 241, 0.15);
          border: 1px solid rgba(99, 102, 241, 0.3);
          display: flex;
          align-items: center;
          justify-content: center;
          color: var(--accent-primary, #818cf8);
        ">
          ${getIcon('cloud', { size: 22 })}
        </div>
        <div>
          <h2 style="font-size: var(--font-size-lg, 17px); font-weight: 700; color: #ffffff; margin: 0;">Firebase Cloud Setup</h2>
          <span style="font-size: var(--font-size-xs, 12px); color: var(--text-secondary, #94a3b8);">Connect your Firebase sync backend</span>
        </div>
      </div>
      <button type="button" class="btn-icon close-fb-config-btn" aria-label="Close modal" style="color: var(--text-secondary, #94a3b8);">
        ${getIcon('x', { size: 20 })}
      </button>
    </div>

    <!-- Quick Instructions Box -->
    <div style="
      background: rgba(99, 102, 241, 0.08);
      border: 1px solid rgba(99, 102, 241, 0.2);
      border-radius: var(--radius-md, 8px);
      padding: var(--space-3, 12px);
      font-size: var(--font-size-xs, 12px);
      line-height: 1.5;
      color: var(--text-secondary, #cbd5e1);
    ">
      <strong style="color: #ffffff; display: block; margin-bottom: 2px;">Where to find your credentials:</strong>
      Open <a href="https://console.firebase.google.com" target="_blank" rel="noreferrer" style="color: var(--accent-primary, #818cf8); text-decoration: underline;">Firebase Console</a> &gt; <em>Project Settings</em> &gt; <em>General</em> &gt; <em>Your Apps</em> &gt; <em>Web app (&lt;/&gt;)</em>. Paste the config snippet below or fill in the fields.
    </div>

    <!-- Smart Paste Area -->
    <div class="form-group" style="display: flex; flex-direction: column; gap: 6px;">
      <label class="form-label" style="font-size: 12px; font-weight: 600; color: var(--text-secondary, #cbd5e1);">
        Quick Paste (JSON or Config Code)
      </label>
      <textarea id="fb-smart-paste" class="form-input" rows="3" placeholder='Paste firebaseConfig object or JSON here...' style="
        font-family: monospace;
        font-size: 11px;
        resize: vertical;
        padding: 8px;
        line-height: 1.4;
      "></textarea>
      <span style="font-size: 11px; color: var(--text-tertiary, #64748b);">Pasting auto-populates the fields below.</span>
    </div>

    <!-- Manual Fields -->
    <form id="firebase-config-form" style="display: flex; flex-direction: column; gap: var(--space-3, 10px);">
      <div class="form-group">
        <label class="form-label" for="fb-api-key" style="font-size: 12px;">API Key *</label>
        <input type="text" id="fb-api-key" class="form-input" placeholder="AIzaSy..." value="${existingConfig.apiKey || ''}" required autocomplete="off" />
      </div>

      <div class="form-group">
        <label class="form-label" for="fb-project-id" style="font-size: 12px;">Project ID *</label>
        <input type="text" id="fb-project-id" class="form-input" placeholder="my-vaultguard-app" value="${existingConfig.projectId || ''}" required autocomplete="off" />
      </div>

      <div class="form-group">
        <label class="form-label" for="fb-auth-domain" style="font-size: 12px;">Auth Domain (Optional)</label>
        <input type="text" id="fb-auth-domain" class="form-input" placeholder="my-vaultguard-app.firebaseapp.com" value="${existingConfig.authDomain || ''}" autocomplete="off" />
      </div>

      <div class="form-group">
        <label class="form-label" for="fb-storage-bucket" style="font-size: 12px;">Storage Bucket (Optional)</label>
        <input type="text" id="fb-storage-bucket" class="form-input" placeholder="my-vaultguard-app.appspot.com" value="${existingConfig.storageBucket || ''}" autocomplete="off" />
      </div>

      <div class="form-group">
        <label class="form-label" for="fb-app-id" style="font-size: 12px;">App ID (Optional)</label>
        <input type="text" id="fb-app-id" class="form-input" placeholder="1:1234567890:web:abcdef" value="${existingConfig.appId || ''}" autocomplete="off" />
      </div>

      <!-- Action Buttons -->
      <div style="display: flex; flex-direction: column; gap: var(--space-2, 8px); margin-top: var(--space-3, 10px);">
        <button type="submit" class="btn btn-primary" id="save-fb-config-btn" style="width: 100%; height: 44px; justify-content: center; font-weight: 600;">
          Save &amp; Connect Backend
        </button>

        ${isFirebaseConfigured() ? `
          <button type="button" class="btn btn-danger" id="clear-fb-config-btn" style="width: 100%; height: 38px; justify-content: center; font-size: 12px; background: rgba(239, 68, 68, 0.15); border: 1px solid rgba(239, 68, 68, 0.4); color: #f87171;">
            Disconnect / Reset Configuration
          </button>
        ` : ''}

        <button type="button" class="btn btn-secondary cancel-fb-config-btn" style="width: 100%; height: 38px; justify-content: center; font-size: 12px;">
          Cancel
        </button>
      </div>
    </form>
  `;

  overlay.appendChild(modal);
  document.body.appendChild(overlay);

  function closeModal() {
    overlay.remove();
    if (typeof onDismiss === 'function') {
      onDismiss();
    }
  }

  // Close handlers
  modal.querySelector('.close-fb-config-btn').addEventListener('click', closeModal);
  modal.querySelector('.cancel-fb-config-btn').addEventListener('click', closeModal);
  overlay.addEventListener('click', (e) => {
    if (e.target === overlay) closeModal();
  });

  // Smart Paste Handler
  const pasteArea = modal.querySelector('#fb-smart-paste');
  const apiKeyInput = modal.querySelector('#fb-api-key');
  const projectIdInput = modal.querySelector('#fb-project-id');
  const authDomainInput = modal.querySelector('#fb-auth-domain');
  const storageBucketInput = modal.querySelector('#fb-storage-bucket');
  const appIdInput = modal.querySelector('#fb-app-id');

  function parseAndPopulateSnippet(text) {
    if (!text || typeof text !== 'string') return;

    try {
      // 1. Try clean JSON
      const jsonMatch = text.match(/\{[\s\S]*\}/);
      let parsed = null;
      if (jsonMatch) {
        try {
          parsed = JSON.parse(jsonMatch[0]);
        } catch (e) {
          // Fallback: extract key-value pairs via regex
          parsed = {};
          const keys = ['apiKey', 'projectId', 'authDomain', 'storageBucket', 'messagingSenderId', 'appId'];
          for (const key of keys) {
            const re = new RegExp(`${key}['"\\s]*:['"\\s]*([a-zA-Z0-9:._-]+)`, 'i');
            const m = text.match(re);
            if (m && m[1]) {
              parsed[key] = m[1].replace(/['",]/g, '').trim();
            }
          }
        }
      }

      if (parsed) {
        if (parsed.apiKey) apiKeyInput.value = parsed.apiKey;
        if (parsed.projectId) projectIdInput.value = parsed.projectId;
        if (parsed.authDomain) authDomainInput.value = parsed.authDomain;
        if (parsed.storageBucket) storageBucketInput.value = parsed.storageBucket;
        if (parsed.appId) appIdInput.value = parsed.appId;

        showToast('Configuration extracted from snippet!', 'success');
      }
    } catch (err) {
      console.warn('Snippet parsing error:', err);
    }
  }

  pasteArea.addEventListener('input', (e) => {
    parseAndPopulateSnippet(e.target.value);
  });
  pasteArea.addEventListener('paste', (e) => {
    setTimeout(() => parseAndPopulateSnippet(e.target.value), 50);
  });

  // Clear config handler
  const clearBtn = modal.querySelector('#clear-fb-config-btn');
  if (clearBtn) {
    clearBtn.addEventListener('click', () => {
      clearFirebaseConfig();
      showToast('Firebase configuration removed', 'info');
      closeModal();
      if (typeof onSaved === 'function') onSaved(null);
    });
  }

  // Form Submit Handler
  const form = modal.querySelector('#firebase-config-form');
  form.addEventListener('submit', (e) => {
    e.preventDefault();

    const apiKey = apiKeyInput.value.trim();
    const projectId = projectIdInput.value.trim();
    const authDomain = authDomainInput.value.trim() || `${projectId}.firebaseapp.com`;
    const storageBucket = storageBucketInput.value.trim() || `${projectId}.appspot.com`;
    const appId = appIdInput.value.trim() || '';

    if (!apiKey || !projectId) {
      showToast('API Key and Project ID are required', 'error');
      return;
    }

    const newConfig = {
      apiKey,
      projectId,
      authDomain,
      storageBucket,
      appId,
    };

    try {
      saveFirebaseConfig(newConfig);
      showToast('Firebase connected successfully!', 'success');
      closeModal();
      if (typeof onSaved === 'function') {
        onSaved(newConfig);
      }
    } catch (err) {
      showToast(err.message || 'Failed to save configuration', 'error');
    }
  });
}
