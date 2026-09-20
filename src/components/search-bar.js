/**
 * VaultGuard — Search Bar Component (search-bar.js)
 */

import { getIcon } from './icons.js';

/**
 * Creates a debounced search input component.
 * 
 * @param {object} options
 * @param {string} [options.placeholder='Search vault...']
 * @param {(query: string) => void} options.onSearch
 * @param {number} [options.debounceMs=150]
 * @returns {HTMLElement}
 */
export function createSearchBar(options) {
  const { placeholder = 'Search logins, cards, notes...', onSearch, debounceMs = 150 } = options;

  const container = document.createElement('div');
  container.className = 'search-box';

  container.innerHTML = `
    <span class="search-icon">${getIcon('search', { size: 18 })}</span>
    <input type="text" placeholder="${placeholder}" autocomplete="off" spellcheck="false" inputmode="search" />
    <button type="button" class="btn-icon search-clear-btn" style="display: none;" title="Clear search">
      ${getIcon('x', { size: 16 })}
    </button>
  `;

  const input = container.querySelector('input');
  const clearBtn = container.querySelector('.search-clear-btn');
  let timeout = null;

  input.addEventListener('input', () => {
    const val = input.value;
    clearBtn.style.display = val ? 'inline-flex' : 'none';

    if (timeout) clearTimeout(timeout);
    timeout = setTimeout(() => {
      if (onSearch) onSearch(val);
    }, debounceMs);
  });

  clearBtn.addEventListener('click', () => {
    input.value = '';
    clearBtn.style.display = 'none';
    input.focus();
    if (onSearch) onSearch('');
  });

  return container;
}

