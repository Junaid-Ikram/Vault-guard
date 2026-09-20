/**
 * VaultGuard — Password Strength Meter Component (strength-meter.js)
 */

import { calculatePasswordStrength } from '../crypto/password-generator.js';

/**
 * Updates or renders the password strength meter inside a container.
 * 
 * @param {HTMLElement} containerEl 
 * @param {string} password 
 * @returns {{ score: number, label: string }}
 */
export function renderStrengthMeter(containerEl, password = '') {
  if (!containerEl) return { score: 0, label: 'Very Weak' };

  const strength = calculatePasswordStrength(password);

  containerEl.innerHTML = `
    <div class="strength-meter-container">
      <div class="strength-bar-track">
        <div class="strength-bar-fill" style="width: ${strength.score}%; background-color: ${strength.color};"></div>
      </div>
      <div class="strength-label" style="color: ${strength.color};">
        ${strength.label}
      </div>
    </div>
  `;

  return strength;
}
