/**
 * VaultGuard — Toast Notification System (toast.js)
 */

import { getIcon } from './icons.js';

let toastContainer = null;

function getOrCreateContainer() {
  if (!toastContainer || !document.body.contains(toastContainer)) {
    toastContainer = document.createElement('div');
    toastContainer.className = 'toast-container';
    document.body.appendChild(toastContainer);
  }
  return toastContainer;
}

/**
 * Displays a toast notification.
 * 
 * @param {string} message 
 * @param {'success'|'error'|'warning'|'info'} [type='info'] 
 * @param {number} [durationMs=3000] 
 */
export function showToast(message, type = 'info', durationMs = 3000) {
  const container = getOrCreateContainer();

  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;

  let iconName = 'shieldCheck';
  if (type === 'success') iconName = 'check';
  else if (type === 'error') iconName = 'alertTriangle';
  else if (type === 'warning') iconName = 'alertTriangle';

  toast.innerHTML = `
    <span style="flex-shrink: 0; display: flex; align-items: center;">${getIcon(iconName, { size: 18 })}</span>
    <span style="flex: 1; line-height: 1.4;">${escapeHtml(message)}</span>
  `;

  container.appendChild(toast);

  const timer = setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateY(-12px)';
    toast.style.transition = 'all 200ms ease';
    setTimeout(() => {
      if (toast.parentNode) toast.parentNode.removeChild(toast);
    }, 200);
  }, durationMs);

  toast.addEventListener('click', () => {
    clearTimeout(timer);
    if (toast.parentNode) toast.parentNode.removeChild(toast);
  });
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}
