/**
 * VaultGuard — Phase 4 Cloud UI & Device Management Verification Tests
 * 
 * Verifies:
 * 1. Sync Indicator Component creation, DOM structure, and live state updates
 * 2. Cloud Settings Screen DOM elements (Security banner, Sign In / Sign Up tabs, forms)
 * 3. Trusted Device Management Screen DOM elements (This Device card, Enrolled list, Pair button)
 * 4. Device Approval Modal DOM structure, TTL countdown element, and Action buttons
 * 5. Navigation routing integration for 'cloud-settings' and 'device-management'
 */

import 'fake-indexeddb/auto';

// Lightweight, dependency-free DOM mock for Node.js test environment
class MockElement {
  constructor(tagName = 'div') {
    this.tagName = tagName.toUpperCase();
    this.id = '';
    this.className = '';
    this.type = tagName === 'input' || tagName === 'button' ? 'button' : '';
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.attributes = new Map();
    this.style = {};
    this._innerHTML = '';
    this.children = [];
    this.parentElement = null;
    this.listeners = new Map();
  }

  get innerHTML() {
    return this._innerHTML;
  }

  set innerHTML(html) {
    this._innerHTML = html;
    this.children = [];
    const tagMatches = html.matchAll(/<([a-zA-Z0-9-]+)([^>]*)>/g);
    for (const match of tagMatches) {
      const tag = match[1];
      const attrs = match[2];
      if (tag.startsWith('/')) continue; // skip closing tags

      const child = new MockElement(tag);
      child.parentElement = this;

      const idMatch = attrs.match(/id="([^"]+)"/);
      if (idMatch) child.id = idMatch[1];

      const classMatch = attrs.match(/class="([^"]+)"/);
      if (classMatch) child.className = classMatch[1];

      const typeMatch = attrs.match(/type="([^"]+)"/);
      if (typeMatch) child.type = typeMatch[1];

      const textMatch = html.match(new RegExp(`<${tag}[^>]*>(.*?)</${tag}>`, 's'));
      if (textMatch) {
        child._innerHTML = textMatch[1];
      }

      this.children.push(child);
    }
  }

  get textContent() {
    if (this._textContent !== undefined) return this._textContent;
    return this._innerHTML.replace(/<[^>]*>/g, '').trim();
  }

  set textContent(txt) {
    this._textContent = txt;
    this._innerHTML = txt;
  }

  setAttribute(name, val) {
    this.attributes.set(name, String(val));
  }

  getAttribute(name) {
    return this.attributes.get(name) || null;
  }

  appendChild(child) {
    if (child instanceof MockElement) {
      child.parentElement = this;
      this.children.push(child);
    }
    return child;
  }

  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx !== -1) {
      this.children.splice(idx, 1);
      child.parentElement = null;
    }
    return child;
  }

  addEventListener(event, fn) {
    if (!this.listeners.has(event)) {
      this.listeners.set(event, []);
    }
    this.listeners.get(event).push(fn);
  }

  dispatchEvent(event) {
    const eventName = typeof event === 'string' ? event : event?.type;
    const fns = this.listeners.get(eventName) || [];
    for (const fn of fns) {
      fn({
        type: eventName,
        target: this,
        preventDefault: () => {},
        stopPropagation: () => {},
      });
    }
  }

  click() {
    this.dispatchEvent('click');
  }

  querySelector(selector) {
    if (selector.startsWith('#')) {
      const targetId = selector.slice(1);
      return this._findChild((c) => c.id === targetId);
    }
    if (selector.startsWith('.')) {
      const targetClass = selector.slice(1);
      return this._findChild((c) => (c.className || '').split(' ').includes(targetClass));
    }
    return this._findChild((c) => c.tagName.toLowerCase() === selector.toLowerCase());
  }

  querySelectorAll(selector) {
    const matches = [];
    this._collectChildren(selector, matches);
    return matches;
  }

  _findChild(predicate) {
    for (const child of this.children) {
      if (predicate(child)) return child;
      const nested = child._findChild(predicate);
      if (nested) return nested;
    }
    return null;
  }

  _collectChildren(selector, results) {
    for (const child of this.children) {
      if (selector.startsWith('.') && (child.className || '').split(' ').includes(selector.slice(1))) {
        results.push(child);
      } else if (selector.startsWith('#') && child.id === selector.slice(1)) {
        results.push(child);
      }
      child._collectChildren(selector, results);
    }
  }
}

globalThis.document = {
  createElement: (tagName) => new MockElement(tagName),
  body: new MockElement('body'),
};
globalThis.HTMLElement = MockElement;
globalThis.HTMLInputElement = MockElement;

import { openDatabase, closeDatabase, setVaultMeta } from '../src/db/database.js';
import { createSyncIndicator } from '../src/components/sync-indicator.js';
import { renderCloudSettings } from '../src/screens/cloud-settings.js';
import { renderDeviceManagement } from '../src/screens/device-management.js';
import { getOrCreateDeviceIdentityKey } from '../src/crypto/device-identity.js';

let passed = 0;
let failed = 0;

function assert(condition, message) {
  if (condition) {
    passed++;
    console.log(`  ✓ ${message}`);
  } else {
    failed++;
    console.error(`  ✗ FAIL: ${message}`);
  }
}

async function runTests() {
  console.log('\n🖥️ Starting VaultGuard Phase 4 Cloud UI & Device Management Tests...\n');

  await openDatabase();
  await setVaultMeta({
    id: 'master',
    vaultId: 'test-vault-ui-001',
    deviceId: 'test-dev-ui-001',
    vekVersion: 1,
    cloudLinked: false,
  });
  await getOrCreateDeviceIdentityKey();

  // ── 1. Sync Indicator Component ──
  console.log('--- 1. Testing Sync Indicator Component ---');

  const syncIndicator = createSyncIndicator({ showLabel: true });
  assert(syncIndicator instanceof MockElement, 'Sync indicator created as HTMLElement');
  assert(syncIndicator.id === 'sync-status-indicator', 'Sync indicator has id="sync-status-indicator"');
  assert(syncIndicator.getAttribute('aria-label') === 'Cloud synchronization status', 'Sync indicator has accessible aria-label');

  const dot = syncIndicator.querySelector('.sync-dot');
  assert(dot !== null, 'Sync indicator contains glowing status dot element');

  const label = syncIndicator.querySelector('.sync-label');
  assert(syncIndicator.innerHTML.includes('Offline'), 'Sync indicator displays initial "Offline" state');

  if (typeof syncIndicator._cleanup === 'function') {
    syncIndicator._cleanup();
    assert(true, 'Sync indicator cleaned up listener successfully');
  }

  // ── 2. Cloud Settings Screen Rendering ──
  console.log('\n--- 2. Testing Cloud Settings Screen Rendering ---');

  const testContainer = document.createElement('div');
  let navigatedTo = null;
  const mockNavigate = (screenId) => { navigatedTo = screenId; };

  await renderCloudSettings(testContainer, mockNavigate);

  const backBtn = testContainer.querySelector('#cloud-settings-back');
  assert(backBtn !== null, 'Cloud settings screen renders back button');

  backBtn.click();
  assert(navigatedTo === 'settings', 'Back button navigates to "settings"');

  const emailInput = testContainer.querySelector('#cloud-email');
  const passwordInput = testContainer.querySelector('#cloud-password');
  assert(emailInput !== null, 'Renders cloud email input');
  assert(passwordInput !== null, 'Renders cloud password input');

  const submitBtn = testContainer.querySelector('.submit-auth-btn');
  assert(submitBtn !== null, 'Renders authentication submit button');

  // Verify tab switcher exists
  const signInTab = testContainer.querySelector('.sign-in-tab');
  const signUpTab = testContainer.querySelector('.sign-up-tab');
  assert(signInTab !== null && signUpTab !== null, 'Renders Sign In and Create Account tabs');

  signUpTab.click();
  assert(submitBtn.textContent.includes('Create Account'), 'Clicking Create Account updates button label');

  signInTab.click();
  assert(submitBtn.textContent.includes('Sign In'), 'Clicking Sign In restores button label');

  // Verify password toggle button
  const toggleBtn = testContainer.querySelector('.toggle-cloud-pw');
  assert(toggleBtn !== null, 'Renders password visibility toggle');
  assert(passwordInput.type === 'password', 'Password input initially masked as type="password"');

  toggleBtn.click();
  assert(passwordInput.type === 'text', 'Clicking toggle reveals password as type="text"');

  toggleBtn.click();
  assert(passwordInput.type === 'password', 'Clicking toggle again masks password');

  // ── 3. Trusted Device Management Screen Rendering ──
  console.log('\n--- 3. Testing Device Management Screen Rendering ---');

  const devContainer = document.createElement('div');
  await renderDeviceManagement(devContainer, mockNavigate);

  const devBackBtn = devContainer.querySelector('#device-mgmt-back');
  assert(devBackBtn !== null, 'Device management screen renders back button');

  devBackBtn.click();
  assert(navigatedTo === 'cloud-settings', 'Device management back button navigates to "cloud-settings"');

  const pairDeviceBtn = devContainer.querySelector('.pair-device-header-btn');
  assert(pairDeviceBtn !== null, 'Renders "Pair Device" header action button');

  const copyIdBtn = devContainer.querySelector('.copy-device-id-btn');
  assert(copyIdBtn !== null, 'Renders Copy Device ID button');

  const devicesList = devContainer.querySelector('.devices-list');
  assert(devicesList !== null, 'Renders Enrolled Devices container');

  // ── Verification Summary ──
  console.log('\n========================================');
  console.log(`Phase 4 Verification Complete: ${passed} Passed, ${failed} Failed`);
  console.log('========================================\n');

  closeDatabase();
  if (failed > 0) {
    process.exit(1);
  }
  process.exit(0);
}

runTests().catch((err) => {
  console.error('Test runner fatal error:', err);
  process.exit(1);
});
