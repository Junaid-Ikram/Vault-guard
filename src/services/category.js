/**
 * VaultGuard — Category Management Service (category.js)
 * 
 * Manages category caching, creation, modification, deletion, and subscriptions.
 */

import { getAllCategories as dbGetAllCategories, saveCategory as dbSaveCategory, deleteCategory as dbDeleteCategory, DEFAULT_CATEGORIES } from '../db/database.js';

let cachedCategories = null;
let categoryMap = null;
const categoryListeners = new Set();

export const CATEGORY_PALETTE = [
  '#6366f1', // Indigo
  '#3b82f6', // Blue
  '#0ea5e9', // Sky
  '#06b6d4', // Cyan
  '#14b8a6', // Teal
  '#10b981', // Emerald
  '#84cc16', // Lime
  '#eab308', // Amber
  '#f97316', // Orange
  '#ef4444', // Red
  '#f43f5e', // Rose
  '#ec4899', // Pink
  '#d946ef', // Fuchsia
  '#8b5cf6', // Violet
  '#64748b', // Slate
];

export const CATEGORY_ICONS = [
  'tag',
  'folder',
  'globe',
  'creditCard',
  'fileText',
  'shoppingBag',
  'mail',
  'user',
  'briefcase',
  'code',
  'server',
  'coffee',
  'heart',
  'bookmark',
  'smartphone',
  'wifi',
  'cloud',
  'music',
  'camera',
  'gamepad',
  'key',
  'shield',
  'star',
  'palette',
];

/**
 * Loads categories from IndexedDB and populates in-memory cache.
 * @param {boolean} [forceRefresh=false]
 * @returns {Promise<Array<object>>}
 */
export async function getCategories(forceRefresh = false) {
  if (cachedCategories && !forceRefresh) {
    return cachedCategories;
  }

  const list = await dbGetAllCategories();
  cachedCategories = list;
  rebuildCategoryMap();
  return cachedCategories;
}

/**
 * Returns the active in-memory category lookup map.
 * @returns {Map<string, object>}
 */
export function getCategoryMapSync() {
  if (!categoryMap) {
    rebuildCategoryMap();
  }
  return categoryMap;
}

/**
 * Returns a category by ID with fallback.
 * @param {string} id 
 * @returns {object}
 */
export function getCategoryByIdSync(id) {
  const map = getCategoryMapSync();
  if (map.has(id)) {
    return map.get(id);
  }
  return {
    id: id || 'cat-personal',
    name: 'Personal',
    icon: 'user',
    color: '#94a3b8',
    order: 999,
  };
}

/**
 * Creates a new custom category.
 * @param {{ name: string, color?: string, icon?: string }} data
 * @returns {Promise<object>}
 */
export async function createCustomCategory(data) {
  const existing = await getCategories();
  const id = `cat-${crypto.randomUUID().slice(0, 8)}`;
  const order = existing.length > 0 ? Math.max(...existing.map((c) => c.order ?? 0)) + 1 : 0;

  const newCat = {
    id,
    name: (data.name || 'New Category').trim(),
    color: data.color || CATEGORY_PALETTE[Math.floor(Math.random() * CATEGORY_PALETTE.length)],
    icon: data.icon || 'tag',
    order,
    isCustom: true,
  };

  await dbSaveCategory(newCat);
  cachedCategories.push(newCat);
  rebuildCategoryMap();
  notifyCategoryListeners();
  return newCat;
}

/**
 * Updates an existing category.
 * @param {string} id 
 * @param {{ name?: string, color?: string, icon?: string }} updates
 * @returns {Promise<object>}
 */
export async function updateCustomCategory(id, updates) {
  const existing = await getCategories();
  const index = existing.findIndex((c) => c.id === id);
  if (index === -1) {
    throw new Error('Category not found');
  }

  const updated = {
    ...existing[index],
    ...updates,
    name: updates.name ? updates.name.trim() : existing[index].name,
  };

  await dbSaveCategory(updated);
  cachedCategories[index] = updated;
  rebuildCategoryMap();
  notifyCategoryListeners();
  return updated;
}

/**
 * Deletes a category by ID.
 * @param {string} id 
 * @returns {Promise<void>}
 */
export async function deleteCustomCategory(id) {
  await dbDeleteCategory(id);
  if (cachedCategories) {
    cachedCategories = cachedCategories.filter((c) => c.id !== id);
  }
  rebuildCategoryMap();
  notifyCategoryListeners();
}

/**
 * Subscribes to category changes.
 * @param {(categories: Array<object>) => void} listener 
 * @returns {() => void} Unsubscribe function
 */
export function subscribeCategories(listener) {
  categoryListeners.add(listener);
  return () => categoryListeners.delete(listener);
}

function notifyCategoryListeners() {
  const list = [...(cachedCategories || [])];
  for (const listener of categoryListeners) {
    try {
      listener(list);
    } catch (e) {
      console.error('Error in category listener:', e);
    }
  }
}

function rebuildCategoryMap() {
  categoryMap = new Map();
  const list = cachedCategories || DEFAULT_CATEGORIES;
  for (const cat of list) {
    categoryMap.set(cat.id, cat);
  }
}
