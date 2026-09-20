import { getIcon } from './icons.js';
import { getCategoryByIdSync } from '../services/category.js';
import { getBrandLogoSvg } from './brand-logos.js';

const TYPE_ICONS = {
  login: 'globe',
  card: 'creditCard',
  note: 'fileText',
  identity: 'user',
};

/**
 * Creates and returns an entry card DOM element.
 * 
 * @param {object} item - SearchableItem or decrypted entry summary
 * @param {(id: string) => void} onOpen
 * @param {(e: Event, item: object) => void} onQuickCopy
 * @returns {HTMLElement}
 */
export function createEntryCard(item, onOpen, onQuickCopy) {
  const card = document.createElement('div');
  card.className = 'entry-card';
  card.dataset.id = item.id;

  const cat = getCategoryByIdSync(item.category);
  const catColor = cat?.color || '#818cf8';
  const catIcon = cat?.icon || 'tag';
  const catName = cat?.name || 'Personal';

  const avatarHtml = renderEntryAvatar(item, catColor);
  const badgeHtml = renderEntryBadge(item, catColor, catIcon, catName);

  card.innerHTML = `
    ${avatarHtml}
    <div class="entry-content">
      <div class="entry-title-row">
        ${item.isFavorite ? `<span class="entry-fav-icon" title="Favorite">${getIcon('star', { size: 13, color: 'var(--color-warning)' })}</span>` : ''}
        <span class="entry-title truncate">${escapeHtml(item.title)}</span>
        ${badgeHtml}
      </div>
      <div class="entry-subtitle truncate">${escapeHtml(item.subtitle || '')}</div>
    </div>
    <div class="entry-actions-group">
      <button type="button" class="btn-icon quick-copy-btn" title="Copy credential">
        ${getIcon('copy', { size: 17 })}
      </button>
      <span class="entry-chevron-icon" aria-hidden="true">
        ${getIcon('chevronRight', { size: 16 })}
      </span>
    </div>
  `;

  card.addEventListener('click', (e) => {
    if (e.target.closest('.quick-copy-btn')) return;
    if (onOpen) onOpen(item.id);
  });

  const copyBtn = card.querySelector('.quick-copy-btn');
  copyBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    if (onQuickCopy) onQuickCopy(e, item);
  });

  return card;
}

function renderEntryAvatar(item, catColor = '#818cf8') {
  if (item && item.type === 'login') {
    const brandSvg = getBrandLogoSvg(item, 38);
    if (brandSvg) {
      return `<div class="entry-avatar brand-avatar" style="background: transparent; padding: 0; display: flex; align-items: center; justify-content: center; box-shadow: 0 2px 6px rgba(0,0,0,0.08);">${brandSvg}</div>`;
    }
  }

  const title = (item && item.title) ? item.title : (typeof item === 'string' ? item : '');
  const firstLetter = title.trim().charAt(0).toUpperCase();
  if (firstLetter && /[A-Z0-9]/.test(firstLetter)) {
    return `<div class="entry-avatar" style="background-color: ${catColor}1c; color: ${catColor}; font-weight: 700;">${firstLetter}</div>`;
  }

  const type = (item && item.type) ? item.type : 'login';
  const iconName = TYPE_ICONS[type] || 'fileText';
  return `<div class="entry-avatar" style="background-color: ${catColor}1c; color: ${catColor};">${getIcon(iconName, { size: 20 })}</div>`;
}

function renderEntryBadge(item, catColor, catIcon, catName) {
  return `
    <span class="entry-category-pill" style="background-color: ${catColor}18; color: ${catColor}; border: 1px solid ${catColor}33;" title="${escapeHtml(catName)}">
      <span style="display: flex;">${getIcon(catIcon, { size: 11 })}</span>
      <span>${escapeHtml(catName)}</span>
    </span>
  `;
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}
