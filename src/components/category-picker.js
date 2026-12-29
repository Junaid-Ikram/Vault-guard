/**
 * VaultGuard — Custom Category Visual Picker Component (category-picker.js)
 * 
 * Elegant, accessible custom dropdown with live color badges, icons, and integrated "+ New Category" creation.
 */

import { getIcon } from './icons.js';
import { showCategoryModal } from './modal.js';
import { createCustomCategory, getCategories } from '../services/category.js';
import { showToast } from './toast.js';
import { canAccessFeature, FEATURES } from '../services/subscription.js';
import { showPaywallModal } from './paywall-modal.js';

/**
 * Creates and returns the interactive category picker DOM element.
 * 
 * @param {object} options
 * @param {string} [options.selectedCategoryId='cat-personal']
 * @param {Array<object>} [options.categories=[]]
 * @param {(categoryId: string, category: object) => void} [options.onChange]
 * @returns {HTMLElement}
 */
export function createCategoryPicker(options = {}) {
  let { selectedCategoryId = 'cat-personal', categories = [], onChange } = options;
  let isOpen = false;

  const wrapper = document.createElement('div');
  wrapper.className = 'category-picker-wrapper';

  // Hidden input for form serialization
  const hiddenInput = document.createElement('input');
  hiddenInput.type = 'hidden';
  hiddenInput.name = 'category';
  hiddenInput.value = selectedCategoryId;
  wrapper.appendChild(hiddenInput);

  // Trigger button
  const triggerBtn = document.createElement('button');
  triggerBtn.type = 'button';
  triggerBtn.className = 'category-picker-trigger';
  triggerBtn.setAttribute('aria-haspopup', 'listbox');
  triggerBtn.setAttribute('aria-expanded', 'false');

  // Floating dropdown menu
  const dropdown = document.createElement('div');
  dropdown.className = 'category-picker-dropdown';
  dropdown.setAttribute('role', 'listbox');

  function getSelectedCategory() {
    return categories.find((c) => c.id === selectedCategoryId) || categories[0] || {
      id: 'cat-personal',
      name: 'Personal',
      icon: 'user',
      color: '#94a3b8',
    };
  }

  function updateTrigger() {
    const cat = getSelectedCategory();
    hiddenInput.value = cat.id;

    triggerBtn.innerHTML = `
      <span class="category-trigger-content">
        <span class="category-icon-pill" style="background-color: ${cat.color}22; color: ${cat.color}; border: 1px solid ${cat.color}44;">
          ${getIcon(cat.icon || 'tag', { size: 15 })}
        </span>
        <span class="category-name-text">${escapeHtml(cat.name)}</span>
      </span>
      <span class="category-chevron-icon" style="color: var(--text-tertiary); display: flex; transition: transform var(--transition-fast);">
        ${getIcon('chevronRight', { size: 16 })}
      </span>
    `;
  }

  function renderDropdownItems() {
    dropdown.innerHTML = '';

    const listEl = document.createElement('div');
    listEl.className = 'category-dropdown-list';

    categories.forEach((cat) => {
      const isSelected = cat.id === selectedCategoryId;
      const item = document.createElement('button');
      item.type = 'button';
      item.className = `category-dropdown-item ${isSelected ? 'active' : ''}`;
      item.dataset.id = cat.id;
      item.setAttribute('role', 'option');
      item.setAttribute('aria-selected', isSelected ? 'true' : 'false');

      item.innerHTML = `
        <span class="category-item-left">
          <span class="category-icon-pill" style="background-color: ${cat.color}22; color: ${cat.color}; border: 1px solid ${cat.color}44;">
            ${getIcon(cat.icon || 'tag', { size: 14 })}
          </span>
          <span class="category-item-name">${escapeHtml(cat.name)}</span>
        </span>
        ${isSelected ? `<span style="color: var(--accent-primary); display: flex;">${getIcon('check', { size: 16 })}</span>` : ''}
      `;

      item.addEventListener('click', (e) => {
        e.stopPropagation();
        selectCategory(cat.id);
        closeDropdown();
      });

      listEl.appendChild(item);
    });

    dropdown.appendChild(listEl);

    // Footer with "+ New Category" button
    const footer = document.createElement('div');
    footer.className = 'category-dropdown-footer';
    footer.innerHTML = `
      <button type="button" class="btn-create-new-cat">
        <span style="color: var(--accent-primary); display: flex;">${getIcon('plus', { size: 16 })}</span>
        <span>Create New Category</span>
      </button>
    `;

    footer.querySelector('.btn-create-new-cat').addEventListener('click', async (e) => {
      e.stopPropagation();
      closeDropdown();

      if (!canAccessFeature(FEATURES.CUSTOM_CATEGORIES)) {
        showPaywallModal({
          feature: FEATURES.CUSTOM_CATEGORIES,
          reason: 'Creating custom categories is a VaultGuard Pro feature.',
          onUpgraded: async () => {
            categories = await getCategories(true);
            renderDropdownItems();
          }
        });
        return;
      }

      const modalResult = await showCategoryModal();
      if (modalResult) {
        try {
          const newCat = await createCustomCategory(modalResult);
          categories = await getCategories(true);
          renderDropdownItems();
          selectCategory(newCat.id);
          showToast(`Category "${newCat.name}" created!`, 'success');
        } catch (err) {
          showToast('Failed to create category', 'error');
        }
      }
    });

    dropdown.appendChild(footer);
  }

  function selectCategory(id) {
    selectedCategoryId = id;
    updateTrigger();
    renderDropdownItems();
    const cat = getSelectedCategory();
    if (onChange) onChange(cat.id, cat);
  }

  function openDropdown() {
    isOpen = true;
    dropdown.classList.add('open');
    triggerBtn.classList.add('active');
    triggerBtn.setAttribute('aria-expanded', 'true');
    const chevron = triggerBtn.querySelector('.category-chevron-icon');
    if (chevron) chevron.style.transform = 'rotate(90deg)';
  }

  function closeDropdown() {
    isOpen = false;
    dropdown.classList.remove('open');
    triggerBtn.classList.remove('active');
    triggerBtn.setAttribute('aria-expanded', 'false');
    const chevron = triggerBtn.querySelector('.category-chevron-icon');
    if (chevron) chevron.style.transform = 'rotate(0deg)';
  }

  triggerBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    if (isOpen) {
      closeDropdown();
    } else {
      openDropdown();
    }
  });

  // Close when clicking outside
  document.addEventListener('click', (e) => {
    if (isOpen && !wrapper.contains(e.target)) {
      closeDropdown();
    }
  });

  // Close on Escape key
  document.addEventListener('keydown', (e) => {
    if (isOpen && e.key === 'Escape') {
      closeDropdown();
    }
  });

  updateTrigger();
  renderDropdownItems();

  wrapper.appendChild(triggerBtn);
  wrapper.appendChild(dropdown);

  // Method to programmatically set category
  wrapper.setCategory = (id) => {
    selectCategory(id);
  };

  // Method to refresh categories list
  wrapper.setCategoriesList = (newCategories) => {
    categories = newCategories;
    updateTrigger();
    renderDropdownItems();
  };

  return wrapper;
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}
