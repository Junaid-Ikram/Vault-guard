/**
 * VaultGuard — Floating Action Button (fab.js)
 */

import { getIcon } from './icons.js';

/**
 * Creates the floating action button element.
 * @param {() => void} onClick 
 * @returns {HTMLElement}
 */
export function createFAB(onClick) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'fab-btn';
  btn.title = 'Add new entry';
  btn.setAttribute('aria-label', 'Add new entry');
  btn.innerHTML = getIcon('plus', { size: 26, strokeWidth: 2.2 });

  btn.addEventListener('click', () => {
    if (onClick) onClick();
  });

  return btn;
}
