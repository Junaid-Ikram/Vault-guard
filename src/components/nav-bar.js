/**
 * VaultGuard — Bottom Navigation Bar (nav-bar.js)
 */

import { getIcon } from './icons.js';

const NAV_TABS = [
  { id: 'dashboard', label: 'Home', icon: 'home' },
  { id: 'vault-list', label: 'Vault', icon: 'vault' },
  { id: 'generator', label: 'Generator', icon: 'key' },
  { id: 'settings', label: 'Settings', icon: 'settings' },
];

/**
 * Creates the bottom navigation bar element.
 * 
 * @param {string} activeTabId 
 * @param {(tabId: string) => void} onTabChange 
 * @returns {HTMLElement}
 */
export function createNavBar(activeTabId, onTabChange) {
  const nav = document.createElement('nav');
  nav.className = 'nav-bar';
  nav.setAttribute('aria-label', 'Main navigation');

  NAV_TABS.forEach((tab) => {
    const item = document.createElement('button');
    item.type = 'button';
    item.className = `nav-item ${tab.id === activeTabId ? 'active' : ''}`;
    item.dataset.tab = tab.id;
    item.setAttribute('aria-label', tab.label);

    item.innerHTML = `
      <span class="nav-indicator"></span>
      <span class="nav-icon">${getIcon(tab.icon, { size: 22 })}</span>
      <span>${tab.label}</span>
    `;

    item.addEventListener('click', () => {
      if (tab.id === activeTabId) return;
      if (onTabChange) onTabChange(tab.id);
    });

    nav.appendChild(item);
  });

  return nav;
}
