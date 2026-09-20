/**
 * VaultGuard — In-Place Password Generator Modal (password-generator-modal.js)
 * 
 * Provides an interactive modal to generate strong passwords directly inside
 * the entry editor without navigating away and losing any typed form data.
 */

import { getIcon } from './icons.js';
import { generatePassword } from '../crypto/password-generator.js';
import { renderStrengthMeter } from './strength-meter.js';
import { copySensitiveText } from '../services/clipboard.js';
import { showToast } from './toast.js';

/**
 * Displays the Password Generator Modal.
 * 
 * @param {object} options
 * @param {string} [options.currentPassword] - Existing password if any
 * @param {(password: string) => void} [options.onSelect] - Callback when "Use This Password" is clicked
 * @returns {Promise<{ password: string } | null>}
 */
export function showPasswordGeneratorModal(options = {}) {
  return new Promise((resolve) => {
    let length = 16;
    let uppercase = true;
    let lowercase = true;
    let numbers = true;
    let symbols = true;
    let avoidAmbiguous = false;
    let currentGenerated = '';

    // Remove existing generator modal if any
    const existing = document.querySelector('.gen-modal-overlay');
    if (existing) existing.remove();

    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay gen-modal-overlay';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');

    overlay.innerHTML = `
      <div class="modal-dialog gen-modal-dialog" style="max-width: 440px; padding: var(--space-5);">
        <!-- Header -->
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: var(--space-4);">
          <div style="display: flex; align-items: center; gap: var(--space-2);">
            <div style="color: var(--accent-primary); display: flex;">
              ${getIcon('key', { size: 22 })}
            </div>
            <h3 style="font-size: var(--font-lg); font-weight: var(--weight-bold); margin: 0;">Generate Password</h3>
          </div>
          <button type="button" class="btn-icon gen-modal-close-btn" title="Close">
            ${getIcon('x', { size: 20 })}
          </button>
        </div>

        <!-- Generated Password Display Box -->
        <div class="card glass-panel" style="padding: var(--space-4); margin-bottom: var(--space-3); text-align: center; background: var(--bg-surface);">
          <div class="gen-pw-display font-mono" data-selectable="true" style="font-size: var(--font-base); font-weight: var(--weight-bold); word-break: break-all; color: var(--accent-primary); margin-bottom: var(--space-3); min-height: 40px; display: flex; align-items: center; justify-content: center; user-select: all; -webkit-user-select: all; letter-spacing: 0.05em;">
            ...
          </div>
          <div class="gen-strength-target" style="margin-bottom: var(--space-3);"></div>

          <div style="display: flex; gap: var(--space-2); justify-content: center;">
            <button type="button" class="btn btn-secondary gen-regen-btn" style="flex: 1; height: 38px; font-size: var(--font-xs); gap: 6px;">
              ${getIcon('refresh', { size: 15 })} Regenerate
            </button>
            <button type="button" class="btn btn-secondary gen-copy-btn" style="flex: 1; height: 38px; font-size: var(--font-xs); gap: 6px;">
              ${getIcon('copy', { size: 15 })} Copy
            </button>
          </div>
        </div>

        <!-- Options Container -->
        <div style="display: flex; flex-direction: column; gap: var(--space-3); margin-bottom: var(--space-4); background: var(--bg-surface-raised, rgba(128,128,128,0.05)); padding: var(--space-3) var(--space-4); border-radius: var(--radius-md); border: 1px solid var(--border-subtle);">
          <!-- Length Slider -->
          <div>
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
              <span style="font-size: var(--font-xs); font-weight: var(--weight-semibold); color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.04em;">Length</span>
              <span class="gen-length-val font-mono" style="font-size: var(--font-sm); font-weight: var(--weight-bold); color: var(--accent-primary);">${length}</span>
            </div>
            <input type="range" class="gen-length-slider" min="8" max="64" value="${length}" style="width: 100%; accent-color: var(--accent-primary); cursor: pointer;" />
          </div>

          <!-- Options Toggles -->
          <div style="display: flex; flex-direction: column; gap: 8px; border-top: 1px solid var(--border-subtle); padding-top: var(--space-2);">
            <label style="display: flex; justify-content: space-between; align-items: center; cursor: pointer; font-size: var(--font-xs);">
              <span>Uppercase Letters (A-Z)</span>
              <input type="checkbox" class="gen-opt-upper" checked style="width: 18px; height: 18px; accent-color: var(--accent-primary);" />
            </label>
            <label style="display: flex; justify-content: space-between; align-items: center; cursor: pointer; font-size: var(--font-xs);">
              <span>Lowercase Letters (a-z)</span>
              <input type="checkbox" class="gen-opt-lower" checked style="width: 18px; height: 18px; accent-color: var(--accent-primary);" />
            </label>
            <label style="display: flex; justify-content: space-between; align-items: center; cursor: pointer; font-size: var(--font-xs);">
              <span>Numbers (0-9)</span>
              <input type="checkbox" class="gen-opt-nums" checked style="width: 18px; height: 18px; accent-color: var(--accent-primary);" />
            </label>
            <label style="display: flex; justify-content: space-between; align-items: center; cursor: pointer; font-size: var(--font-xs);">
              <span>Symbols (!@#$%^&*)</span>
              <input type="checkbox" class="gen-opt-syms" checked style="width: 18px; height: 18px; accent-color: var(--accent-primary);" />
            </label>
            <label style="display: flex; justify-content: space-between; align-items: center; cursor: pointer; font-size: var(--font-xs); color: var(--text-tertiary);">
              <span>Avoid Ambiguous (1, l, I, 0, O)</span>
              <input type="checkbox" class="gen-opt-ambig" style="width: 18px; height: 18px; accent-color: var(--accent-primary);" />
            </label>
          </div>
        </div>

        <!-- Primary Action: Insert / Use Password -->
        <button type="button" class="btn btn-primary gen-use-pw-btn" style="width: 100%; height: 48px; font-size: var(--font-sm); font-weight: var(--weight-semibold); gap: 8px;">
          ${getIcon('check', { size: 18 })} Use This Password
        </button>
      </div>
    `;

    document.body.appendChild(overlay);

    const displayEl = overlay.querySelector('.gen-pw-display');
    const strengthTarget = overlay.querySelector('.gen-strength-target');
    const lengthSlider = overlay.querySelector('.gen-length-slider');
    const lengthVal = overlay.querySelector('.gen-length-val');

    const optUpper = overlay.querySelector('.gen-opt-upper');
    const optLower = overlay.querySelector('.gen-opt-lower');
    const optNums = overlay.querySelector('.gen-opt-nums');
    const optSyms = overlay.querySelector('.gen-opt-syms');
    const optAmbig = overlay.querySelector('.gen-opt-ambig');

    function update() {
      length = parseInt(lengthSlider.value, 10);
      lengthVal.textContent = length;

      uppercase = optUpper.checked;
      lowercase = optLower.checked;
      numbers = optNums.checked;
      symbols = optSyms.checked;
      avoidAmbiguous = optAmbig.checked;

      const { password } = generatePassword({
        length,
        uppercase,
        lowercase,
        numbers,
        symbols,
        avoidAmbiguous,
      });

      currentGenerated = password;
      displayEl.textContent = password;
      renderStrengthMeter(strengthTarget, password);
    }

    lengthSlider.addEventListener('input', update);
    optUpper.addEventListener('change', update);
    optLower.addEventListener('change', update);
    optNums.addEventListener('change', update);
    optSyms.addEventListener('change', update);
    optAmbig.addEventListener('change', update);

    overlay.querySelector('.gen-regen-btn').addEventListener('click', update);

    overlay.querySelector('.gen-copy-btn').addEventListener('click', async () => {
      if (currentGenerated) {
        const res = await copySensitiveText(currentGenerated);
        if (res && res.clearSeconds > 0) {
          showToast(`Copied! Auto-clears in ${res.clearSeconds}s`, 'success');
        } else {
          showToast('Password copied to clipboard', 'success');
        }
      }
    });

    const close = (result = null) => {
      document.removeEventListener('keydown', handleKey);
      overlay.classList.add('modal-closing');
      setTimeout(() => {
        if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
        resolve(result);
      }, 200);
    };

    const handleKey = (e) => {
      if (e.key === 'Escape') close(null);
    };
    document.addEventListener('keydown', handleKey);

    overlay.querySelector('.gen-modal-close-btn').addEventListener('click', () => close(null));
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) close(null);
    });

    overlay.querySelector('.gen-use-pw-btn').addEventListener('click', () => {
      if (options.onSelect) {
        options.onSelect(currentGenerated);
      }
      close({ password: currentGenerated });
    });

    update();
  });
}
