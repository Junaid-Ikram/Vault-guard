/**
 * VaultGuard — Password Generator Screen (generator.js)
 */

import { getIcon } from '../components/icons.js';
import { generatePassword } from '../crypto/password-generator.js';
import { renderStrengthMeter } from '../components/strength-meter.js';
import { copySensitiveText } from '../services/clipboard.js';
import { lockVault } from '../services/vault.js';
import { showToast } from '../components/toast.js';

/**
 * Renders the Password Generator Screen.
 * 
 * @param {HTMLElement} containerEl 
 * @param {(screenId: string, params?: object) => void} navigate 
 * @param {object} [params] - { returnToEntry?: { id: string|null, type: string, mode: string } }
 */
export function renderGenerator(containerEl, navigate, params = {}) {
  let length = 16;
  let uppercase = true;
  let lowercase = true;
  let numbers = true;
  let symbols = true;
  let avoidAmbiguous = false;

  let currentGenerated = '';

  containerEl.innerHTML = '';
  const screen = document.createElement('div');
  screen.className = 'screen';

  // 1. Header
  const header = document.createElement('header');
  header.className = 'app-header';
  header.innerHTML = `
    <div style="display: flex; align-items: center; gap: var(--space-2);">
      ${params.returnToEntry ? `
        <button type="button" class="btn-icon back-to-entry-btn" title="Back to Entry">
          ${getIcon('arrowLeft', { size: 20 })}
        </button>
      ` : ''}
      <div class="header-title" style="display: flex; align-items: center; gap: var(--space-2);">
        <span style="color: var(--accent-primary); display: flex;">${getIcon('key', { size: 24 })}</span>
        <span>Password Generator</span>
      </div>
    </div>
    <button type="button" class="btn-icon lock-btn" title="Lock vault">
      ${getIcon('lock', { size: 20 })}
    </button>
  `;
  screen.appendChild(header);

  if (params.returnToEntry) {
    header.querySelector('.back-to-entry-btn')?.addEventListener('click', () => {
      navigate('entry-detail', {
        id: params.returnToEntry.id,
        type: params.returnToEntry.type,
        mode: params.returnToEntry.mode,
        draft: params.returnToEntry.draft,
      });
    });
  }

  header.querySelector('.lock-btn').addEventListener('click', () => {
    lockVault();
    showToast('Vault locked', 'info');
    navigate('lock');
  });

  // 2. Content
  const content = document.createElement('div');
  content.className = 'screen-container';

  content.innerHTML = `
    <!-- Output Box -->
    <div class="card glass-panel" style="padding: var(--space-5); margin-bottom: var(--space-4); text-align: center;">
      <div class="generated-pw-display font-mono" data-selectable="true" style="font-size: var(--font-lg); font-weight: var(--weight-bold); word-break: break-all; color: var(--accent-primary); margin-bottom: var(--space-4); min-height: 48px; display: flex; align-items: center; justify-content: center;">
        ...
      </div>

      <div class="generator-strength-target" style="margin-bottom: var(--space-4);"></div>

      <div style="display: flex; gap: var(--space-3); justify-content: center;">
        <button type="button" class="btn btn-secondary regen-btn" style="flex: 1;">
          ${getIcon('refresh', { size: 18 })} Regenerate
        </button>
        <button type="button" class="btn btn-primary copy-btn" style="flex: 1;">
          ${getIcon('copy', { size: 18 })} Copy
        </button>
      </div>

      ${params.returnToEntry ? `
        <button type="button" class="btn btn-primary use-pw-btn" style="width: 100%; margin-top: var(--space-3); background: var(--cat-finance);">
          ${getIcon('check', { size: 18 })} Use This Password
        </button>
      ` : ''}
    </div>

    <!-- Options Controls -->
    <div class="card" style="padding: var(--space-4); display: flex; flex-direction: column; gap: var(--space-4);">
      <!-- Length Slider -->
      <div>
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: var(--space-2);">
          <span style="font-size: var(--font-sm); font-weight: var(--weight-semibold);">Password Length</span>
          <span class="length-display font-mono" style="font-size: var(--font-base); font-weight: var(--weight-bold); color: var(--accent-primary);">${length}</span>
        </div>
        <input type="range" class="length-slider" min="8" max="64" value="${length}" style="width: 100%; accent-color: var(--accent-primary); cursor: pointer;" />
      </div>

      <!-- Toggles Grid -->
      <div style="display: flex; flex-direction: column; gap: var(--space-3); border-top: 1px solid var(--border-subtle); padding-top: var(--space-4);">
        <label style="display: flex; justify-content: space-between; align-items: center; cursor: pointer;">
          <span style="font-size: var(--font-sm);">Uppercase Letters (A-Z)</span>
          <input type="checkbox" class="opt-upper" checked style="width: 20px; height: 20px; accent-color: var(--accent-primary);" />
        </label>

        <label style="display: flex; justify-content: space-between; align-items: center; cursor: pointer;">
          <span style="font-size: var(--font-sm);">Lowercase Letters (a-z)</span>
          <input type="checkbox" class="opt-lower" checked style="width: 20px; height: 20px; accent-color: var(--accent-primary);" />
        </label>

        <label style="display: flex; justify-content: space-between; align-items: center; cursor: pointer;">
          <span style="font-size: var(--font-sm);">Numbers (0-9)</span>
          <input type="checkbox" class="opt-numbers" checked style="width: 20px; height: 20px; accent-color: var(--accent-primary);" />
        </label>

        <label style="display: flex; justify-content: space-between; align-items: center; cursor: pointer;">
          <span style="font-size: var(--font-sm);">Symbols (!@#$%^&*)</span>
          <input type="checkbox" class="opt-symbols" checked style="width: 20px; height: 20px; accent-color: var(--accent-primary);" />
        </label>

        <label style="display: flex; justify-content: space-between; align-items: center; cursor: pointer;">
          <span style="font-size: var(--font-sm); color: var(--text-secondary);">Avoid Ambiguous (1, l, I, 0, O)</span>
          <input type="checkbox" class="opt-ambiguous" style="width: 20px; height: 20px; accent-color: var(--accent-primary);" />
        </label>
      </div>
    </div>
  `;

  screen.appendChild(content);
  containerEl.appendChild(screen);

  const displayEl = screen.querySelector('.generated-pw-display');
  const strengthTarget = screen.querySelector('.generator-strength-target');
  const lengthSlider = screen.querySelector('.length-slider');
  const lengthDisplay = screen.querySelector('.length-display');

  const optUpper = screen.querySelector('.opt-upper');
  const optLower = screen.querySelector('.opt-lower');
  const optNumbers = screen.querySelector('.opt-numbers');
  const optSymbols = screen.querySelector('.opt-symbols');
  const optAmbiguous = screen.querySelector('.opt-ambiguous');

  function update() {
    length = parseInt(lengthSlider.value, 10);
    lengthDisplay.textContent = length;

    uppercase = optUpper.checked;
    lowercase = optLower.checked;
    numbers = optNumbers.checked;
    symbols = optSymbols.checked;
    avoidAmbiguous = optAmbiguous.checked;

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
  optNumbers.addEventListener('change', update);
  optSymbols.addEventListener('change', update);
  optAmbiguous.addEventListener('change', update);

  screen.querySelector('.regen-btn').addEventListener('click', update);

  screen.querySelector('.copy-btn').addEventListener('click', async () => {
    if (currentGenerated) {
      const res = await copySensitiveText(currentGenerated);
      if (res && res.clearSeconds > 0) {
        showToast(`Generated password copied (auto-clears in ${res.clearSeconds}s)`, 'success');
      } else {
        showToast('Generated password copied to clipboard', 'success');
      }
    }
  });

  const usePwBtn = screen.querySelector('.use-pw-btn');
  if (usePwBtn && params.returnToEntry) {
    usePwBtn.addEventListener('click', () => {
      navigate('entry-detail', {
        id: params.returnToEntry.id,
        type: params.returnToEntry.type,
        mode: params.returnToEntry.mode,
        generatedPassword: currentGenerated,
        draft: {
          ...(params.returnToEntry.draft || {}),
          password: currentGenerated,
        },
      });
    });
  }

  update();
}
